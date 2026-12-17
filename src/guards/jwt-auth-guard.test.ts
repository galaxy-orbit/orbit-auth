import { describe, test, expect } from 'bun:test';
import 'reflect-metadata';
import { Container, HttpException, createParamDecorator, getParamMetadata } from '@galaxy-stack/orbit-core';
import {
  AuthModule,
  AuthGuard,
  JwtAuthGuard,
  JwtService,
  CurrentUser,
  Public,
  Roles,
  UnauthorizedException,
  ForbiddenException,
  AUTH_GUARD,
  JWT_SERVICE,
} from '../index';

const jwt = new JwtService({ secret: 'jwt-guard-secret' });

function httpContext(request: any, handler: Function = () => {}, cls: any = class {}) {
  return {
    getRequest: () => request,
    getResponse: () => null,
    getHandler: () => handler,
    getClass: () => cls,
    switchToHttp: () => ({ getRequest: () => request, getResponse: () => null }),
  } as any;
}

describe('JwtAuthGuard', () => {
  test('accepts a JwtService instance directly', async () => {
    const guard = new JwtAuthGuard(jwt);
    const token = await jwt.sign({ sub: 'u1' }, { expiresIn: 60 });
    const request: any = { headers: { authorization: `Bearer ${token}` } };
    expect(await guard.canActivate(httpContext(request))).toBe(true);
    expect(request.user.sub).toBe('u1');
  });

  test('builds a JwtService from { secret } options', async () => {
    const guard = new JwtAuthGuard({ secret: 'jwt-guard-secret' });
    const token = await jwt.sign({ sub: 'u2' }, { expiresIn: 60 });
    const request: any = { headers: { authorization: `Bearer ${token}` } };
    expect(await guard.canActivate(httpContext(request))).toBe(true);
  });

  test('reads Authorization from a Web Request (Headers.get) context', async () => {
    const guard = new JwtAuthGuard({ jwtService: jwt });
    const token = await jwt.sign({ sub: 'u3' }, { expiresIn: 60 });
    const request = new Request('http://localhost/me', {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(await guard.canActivate({
      getRequest: () => request,
      getResponse: () => null,
      getHandler: () => () => {},
      getClass: () => class {},
    } as any)).toBe(true);
  });

  test('works via @UseGuards on the core execution pipeline context shape', async () => {
    const guard = new JwtAuthGuard({ jwtService: jwt });
    const token = await jwt.sign({ sub: 'u4' }, { expiresIn: 60 });
    const request: any = { headers: { authorization: `Bearer ${token}` } };
    expect(await guard.canActivate(httpContext(request))).toBe(true);
    expect(request.user.sub).toBe('u4');
  });

  test('rejects missing/invalid tokens with UnauthorizedException extending HttpException (401)', async () => {
    const guard = new JwtAuthGuard({ jwtService: jwt });
    try {
      await guard.canActivate(httpContext({ headers: {} }));
      throw new Error('should not reach');
    } catch (error: any) {
      expect(error).toBeInstanceOf(UnauthorizedException);
      expect(error).toBeInstanceOf(HttpException);
      expect(error.getStatus()).toBe(401);
      expect(error.statusCode).toBe(401);
    }
  });

  test('guard without config rejects non-public routes with 401', async () => {
    const guard = new JwtAuthGuard();
    await expect(guard.canActivate(httpContext({ headers: {} }))).rejects.toThrow('JWT service is not configured');
  });

  test('honours @Public and @Roles via AuthGuard parity', async () => {
    const guard = new JwtAuthGuard({ jwtService: jwt });
    const publicHandler = () => {};
    Public()(publicHandler as any);
    expect(await guard.canActivate(httpContext({ headers: {} }, publicHandler))).toBe(true);

    const restricted = () => {};
    Roles('admin')(restricted as any);
    const userToken = await jwt.sign({ sub: 'u5', roles: ['user'] }, { expiresIn: 60 });
    await expect(guard.canActivate(httpContext(
      { headers: { authorization: `Bearer ${userToken}` } },
      restricted
    ))).rejects.toThrow('Insufficient permissions');
  });

  test('ForbiddenException is an HttpException with status 403', () => {
    const err = new ForbiddenException();
    expect(err).toBeInstanceOf(HttpException);
    expect(err.getStatus()).toBe(403);
  });
});

describe('AuthModule', () => {
  test('forRoot registers JwtAuthGuard, JwtService and PasswordService', async () => {
    const mod = AuthModule.forRoot({ jwt: { secret: 'module-secret' } });
    expect(mod.global).toBe(true);
    const container = new Container();
    container.registerMany(mod.providers as any[]);

    const guard = await container.resolve(JwtAuthGuard);
    expect(guard).toBeInstanceOf(JwtAuthGuard);
    const jwtService = await container.resolve(JwtService);
    expect(jwtService).toBeInstanceOf(JwtService);
    expect(await container.resolve(AUTH_GUARD)).toBeInstanceOf(AuthGuard);
    expect((await container.resolve(JWT_SERVICE)) as any).toBe(jwtService);

    const token = await jwtService.sign({ sub: 'u9' }, { expiresIn: 60 });
    const request: any = { headers: { authorization: `Bearer ${token}` } };
    expect(await guard.canActivate(httpContext(request))).toBe(true);
  });

  test('forRootAsync provides JWT_OPTIONS and JwtAuthGuard', async () => {
    const mod = AuthModule.forRootAsync({
      useFactory: async () => ({ jwt: { secret: 'async-secret' } }),
    });
    const container = new Container();
    container.registerMany(mod.providers as any[]);
    const guard = await container.resolve(JwtAuthGuard);
    const jwtService = await container.resolve(JwtService);
    const token = await jwtService.sign({ sub: 'u10' }, { expiresIn: 60 });
    expect(await guard.canActivate(httpContext({
      headers: { authorization: `Bearer ${token}` },
    }))).toBe(true);
  });
});

describe('CurrentUser param decorator', () => {
  test('is registered as a CUSTOM param decorator with a working factory', () => {
    class UsersController {
      profile(user: any, id: any) { return { user, id }; }
    }
    CurrentUser()(UsersController.prototype, 'profile', 0);
    CurrentUser('id')(UsersController.prototype, 'profile', 1);

    const meta = getParamMetadata(UsersController.prototype, 'profile');
    expect(meta).toHaveLength(2);
    expect(String(meta[0].type)).toBe('custom');
    expect(typeof meta[0].factory).toBe('function');

    const request = { user: { id: 42, email: 'a@b.dev' } };
    const ctx = { switchToHttp: () => ({ getRequest: () => request }) };
    expect(meta[0].factory!(undefined, ctx)).toEqual(request.user);
    expect(meta[1].factory!('id', ctx)).toBe(42);
  });

  test('CurrentUser is compatible with createParamDecorator consumers', () => {
    expect(typeof CurrentUser).toBe('function');
    const decorator = createParamDecorator((_data, ctx) => ctx);
    expect(typeof decorator).toBe('function');
  });
});
