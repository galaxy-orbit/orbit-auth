import 'reflect-metadata';
import { UnauthorizedException as CoreUnauthorizedException, ForbiddenException as CoreForbiddenException } from '@galaxy-stack/orbit-core';
import type { AuthContext, JwtModuleOptions, JwtPayload } from '../interfaces/auth.interface';
import { JwtService } from '../services/jwt.service';

export const PUBLIC_METADATA = 'auth:public';
export const ROLES_METADATA = 'auth:roles';

/**
 * Extends the core HttpException (re-exported from orbit-common) so the Orbit
 * pipeline maps guard rejections to 401 instead of a generic 500.
 */
export class UnauthorizedException extends CoreUnauthorizedException {
  public readonly statusCode = 401;

  constructor(message: string = 'Unauthorized') {
    super(message);
    this.name = 'UnauthorizedException';
  }
}

export class ForbiddenException extends CoreForbiddenException {
  public readonly statusCode = 403;

  constructor(message: string = 'Forbidden') {
    super(message);
    this.name = 'ForbiddenException';
  }
}

function readHeader(request: any, name: string): string | null {
  const headers = request?.headers;
  if (!headers) return null;
  if (typeof headers.get === 'function') {
    return headers.get(name);
  }
  const lower = name.toLowerCase();
  const entry = Object.keys(headers).find(key => key.toLowerCase() === lower);
  return entry ? headers[entry] : null;
}

export interface AuthGuardOptions {
  jwtService: JwtService;
  extractToken?: (request: any) => string | null;
  validateUser?: (payload: JwtPayload) => Promise<any> | any;
}

export class AuthGuard {
  private readonly jwtService: JwtService;
  private readonly extractToken: (request: any) => string | null;
  private readonly validateUser?: (payload: JwtPayload) => Promise<any> | any;

  constructor(options: AuthGuardOptions) {
    this.jwtService = options.jwtService;
    this.extractToken = options.extractToken || this.defaultExtractToken;
    this.validateUser = options.validateUser;
  }

  private defaultExtractToken(request: any): string | null {
    // Supports both Web Request (Headers instance) and plain-object mocks.
    const authorization = readHeader(request, 'authorization');
    
    if (!authorization) {
      return null;
    }

    const [type, token] = authorization.split(' ');
    
    if (type?.toLowerCase() !== 'bearer' || !token) {
      return null;
    }

    return token;
  }

  async canActivate(context: AuthContext): Promise<boolean> {
    const handler = context.getHandler();
    const classRef = context.getClass();

    const isPublic = Reflect.getMetadata(PUBLIC_METADATA, handler) ||
                     Reflect.getMetadata(PUBLIC_METADATA, classRef);

    if (isPublic) {
      return true;
    }

    const request = context.getRequest();
    const token = this.extractToken(request);

    if (!token) {
      throw new UnauthorizedException('No token provided');
    }

    try {
      const payload = await this.jwtService.verify(token);
      
      let user = payload;
      if (this.validateUser) {
        user = await this.validateUser(payload);
        if (!user) {
          throw new UnauthorizedException('Invalid user');
        }
      }

      try {
        request.user = user;
      } catch {
        // Some fetch Request implementations are non-extensible; define instead.
        try {
          Object.defineProperty(request, 'user', { value: user, configurable: true, writable: true });
        } catch {
          // ignore — context without user slot
        }
      }

      const requiredRoles: string[] = Reflect.getMetadata(ROLES_METADATA, handler) ||
                                       Reflect.getMetadata(ROLES_METADATA, classRef) ||
                                       [];

      if (requiredRoles.length > 0) {
        const userRoles = user.roles || user.role || [];
        const roles = Array.isArray(userRoles) ? userRoles : [userRoles];
        
        const hasRole = requiredRoles.some(role => roles.includes(role));
        if (!hasRole) {
          throw new ForbiddenException('Insufficient permissions');
        }
      }

      return true;
    } catch (error) {
      if (error instanceof UnauthorizedException || error instanceof ForbiddenException) {
        throw error;
      }
      throw new UnauthorizedException('Invalid token');
    }
  }
}

export const AUTH_GUARD = Symbol('AUTH_GUARD');


export interface JwtAuthGuardOptions extends Partial<Omit<JwtModuleOptions, 'signOptions' | 'verifyOptions'>> {
  /** Pre-built JwtService (e.g. resolved from DI). */
  jwtService?: JwtService;
  /** Shorthand for an HS* secret when no jwtService is supplied. */
  secret?: string;
  signOptions?: JwtModuleOptions['signOptions'];
  verifyOptions?: JwtModuleOptions['verifyOptions'];
  extractToken?: (request: any) => string | null;
  validateUser?: (payload: JwtPayload) => Promise<any> | any;
}

const EMPTY_HANDLER = function emptyHandler(): void {};
class EmptyController {}

function toAuthContext(context: any): AuthContext {
  const http = typeof context?.switchToHttp === 'function' ? context.switchToHttp() : undefined;
  return {
    getRequest: () => http?.getRequest?.() ?? context?.getRequest?.() ?? {},
    getResponse: () => http?.getResponse?.() ?? context?.getResponse?.() ?? null,
    getHandler: () => context?.getHandler?.() ?? EMPTY_HANDLER,
    getClass: () => context?.getClass?.() ?? EmptyController,
  };
}

/**
 * Ready-to-use JWT guard.
 *
 * Usable as @UseGuards(JwtAuthGuard): AuthModule registers a configured
 * instance in DI. Also constructible standalone:
 *   new JwtAuthGuard()                      // no config -> every non-public token rejected
 *   new JwtAuthGuard({ secret })           // creates an HS* JwtService
 *   new JwtAuthGuard({ jwtService })       // reuse a JwtService
 *   new JwtAuthGuard(jwtService)           // shorthand
 */
export class JwtAuthGuard {
  private readonly options: JwtAuthGuardOptions;
  private jwtService?: JwtService;

  constructor(options: JwtAuthGuardOptions | JwtService = {}) {
    if (options && typeof (options as JwtService).sign === 'function' && typeof (options as JwtService).verify === 'function') {
      this.options = {};
      this.jwtService = options as JwtService;
    } else {
      this.options = (options ?? {}) as JwtAuthGuardOptions;
      this.jwtService = this.options.jwtService;
    }
  }

  private resolveJwtService(): JwtService {
    if (this.jwtService) return this.jwtService;
    if (this.options.secret || this.options.privateKey || this.options.publicKey) {
      this.jwtService = new JwtService({
        secret: this.options.secret,
        privateKey: this.options.privateKey,
        publicKey: this.options.publicKey,
        signOptions: this.options.signOptions,
        verifyOptions: this.options.verifyOptions,
      });
      return this.jwtService;
    }
    throw new UnauthorizedException('JWT service is not configured');
  }

  async canActivate(context: any): Promise<boolean> {
    const guard = new AuthGuard({
      jwtService: this.resolveJwtService(),
      extractToken: this.options.extractToken,
      validateUser: this.options.validateUser,
    });
    return guard.canActivate(toAuthContext(context));
  }
}
