import { describe, test, expect } from 'bun:test';
import 'reflect-metadata';
import { Container } from '@galaxy-stack/orbit-core';
import {
  AuthModule,
  JwtModule,
  AUTH_MODULE_OPTIONS,
  JwtService,
  JWT_SERVICE,
  JWT_OPTIONS,
  PasswordService,
  PASSWORD_SERVICE,
  AuthGuard,
  AUTH_GUARD,
  JwtAuthGuard,
  Public,
  Roles,
  CurrentUser,
  UnauthorizedException,
  ForbiddenException,
  PUBLIC_METADATA,
  ROLES_METADATA,
} from './index';
import { createParamDecorator } from '@galaxy-stack/orbit-core';

function ctxFor(request: any, handler: any = function h() {}, cls: any = class C {}) {
  return {
    switchToHttp: () => ({ getRequest: () => request, getResponse: () => ({}) }),
    getRequest: () => request,
    getResponse: () => ({}),
    getHandler: () => handler,
    getClass: () => cls,
  };
}

describe('JwtModule', () => {
  test('register provides JwtService + options', async () => {
    const mod = JwtModule.register({ secret: 'module-secret' });
    expect(mod.module).toBe(JwtModule);
    expect(mod.exports).toContain(JWT_SERVICE);
    const container = new Container();
    container.registerMany(mod.providers as any[]);
    expect(await container.resolve<JwtService>(JwtService)).toBeInstanceOf(JwtService);
    expect(await container.resolve<any>(JWT_OPTIONS as any)).toEqual({ secret: 'module-secret' });
  });

  test('registerAsync resolves options and builds JwtService', async () => {
    const mod = JwtModule.registerAsync({
      useFactory: async () => ({ secret: 'async-secret', signOptions: { expiresIn: 60 } }),
    });
    expect(mod.module).toBe(JwtModule);
    const container = new Container();
    container.registerMany(mod.providers as any[]);
    const jwt = await container.resolve<JwtService>(JwtService);
    const token = await jwt.sign({ sub: 'u1' });
    const payload = await jwt.verify(token);
    expect(payload.sub).toBe('u1');

    // inject array is forwarded
    const withInject = JwtModule.registerAsync({
      inject: ['CFG'],
      imports: [],
      useFactory: (cfg: any) => ({ secret: cfg.secret }),
    });
    const c2 = new Container();
    c2.register({ provide: 'CFG', useValue: { secret: 'injected-secret' } });
    c2.registerMany(withInject.providers as any[]);
    const jwt2 = await c2.resolve<JwtService>(JwtService);
    expect((await jwt2.verify(await jwt2.sign({ a: 1 }))).a).toBe(1);
  });
});

describe('AuthModule', () => {
  test('forRoot wires JwtService, PasswordService, AuthGuard and JwtAuthGuard', async () => {
    const mod = AuthModule.forRoot({
      jwt: { secret: 'auth-secret', signOptions: { expiresIn: 120 } },
      password: { timeCost: 2 },
      guard: { validateUser: async (payload: any) => ({ id: payload.sub, roles: ['admin'] }) },
    });
    expect(mod.module).toBe(AuthModule);
    expect(mod.global).toBe(true);
    const container = new Container();
    container.registerMany(mod.providers as any[]);
    const jwt = await container.resolve<JwtService>(JwtService);
    const pw = await container.resolve<PasswordService>(PasswordService);
    const guard = await container.resolve<AuthGuard>(AuthGuard);
    const jwtGuard = await container.resolve<JwtAuthGuard>(JwtAuthGuard);

    expect(await container.resolve<any>(JWT_SERVICE as any)).toBe(jwt);
    expect(await container.resolve<any>(PASSWORD_SERVICE as any)).toBe(pw);
    expect(await container.resolve<any>(AUTH_GUARD as any)).toBe(guard);
    expect(await container.resolve<any>(AUTH_MODULE_OPTIONS as any)).toMatchObject({ jwt: { secret: 'auth-secret' } });

    const token = await jwt.sign({ sub: '42' });
    const ok = await guard.canActivate(ctxFor({ headers: new Headers({ authorization: `Bearer ${token}` }) }));
    expect(ok).toBe(true);
    const ok2 = await jwtGuard.canActivate(ctxFor({ headers: new Headers({ authorization: `Bearer ${token}` }) }));
    expect(ok2).toBe(true);

    // custom guard options applied via AuthGuard
    await expect(jwtGuard.canActivate(ctxFor({ headers: new Headers() }))).rejects.toBeInstanceOf(UnauthorizedException);
  });

  test('forRootAsync resolves options and can be non-global', async () => {
    expect(AuthModule.forRoot({ isGlobal: false }).global).toBe(false);
    const mod = AuthModule.forRootAsync({
      useFactory: async () => ({ jwt: { secret: 'async-auth' } }),
      imports: [],
    });
    expect(mod.module).toBe(AuthModule);
    const container = new Container();
    container.registerMany(mod.providers as any[]);
    const jwt = await container.resolve<JwtService>(JwtService);
    const token = await jwt.sign({ sub: 'x' });
    expect((await jwt.verify(token)).sub).toBe('x');
    const guard = await container.resolve<JwtAuthGuard>(JwtAuthGuard);
    expect(await guard.canActivate(ctxFor({ headers: new Headers({ authorization: `Bearer ${token}` }) }))).toBe(true);
  });

  test('default options (no jwt config) still construct services', async () => {
    const mod = AuthModule.forRoot();
    const container = new Container();
    container.registerMany(mod.providers as any[]);
    const jwt = await container.resolve<JwtService>(JwtService);
    await expect(jwt.sign({ a: 1 })).rejects.toThrow('No secret or private key configured');
    const guard = await container.resolve<JwtAuthGuard>(JwtAuthGuard);
    await expect(guard.canActivate(ctxFor({ headers: new Headers() }))).rejects.toBeInstanceOf(UnauthorizedException);
  });
});

describe('JwtService sign/verify options', () => {
  test('issuer, audience, subject, jwtid, notBefore and numeric expiresIn are applied', async () => {
    const jwt = new JwtService({ secret: 's3cr3t' });
    const token = await jwt.sign(
      { sub: 'user-1', roles: ['user'] },
      { issuer: 'orbit', audience: 'api', jwtid: 'jti-1', notBefore: 0, expiresIn: 60 }
    );
    const payload: any = await jwt.verify(token, { issuer: 'orbit', audience: 'api', clockTolerance: 5, maxTokenAge: '1h' });
    expect(payload.sub).toBe('user-1');
    expect(payload.iss).toBe('orbit');
    expect(payload.aud).toBe('api');
    expect(payload.jti).toBe('jti-1');
    expect(payload.exp).toBeGreaterThan(payload.iat);

    // subject option overrides the sub claim (jose semantics)
    const withSubject = await jwt.sign({ sub: 'ignored' }, { subject: 'subj', expiresIn: 60 });
    expect((await jwt.verify(withSubject)).sub).toBe('subj');
    await expect(jwt.verify(withSubject, { subject: 'other' })).rejects.toThrow();

    await expect(jwt.verify(token, { issuer: 'other' })).rejects.toThrow();
  });

  test('string expiresIn/notBefore, signAsync/verifyAsync/decode aliases', async () => {
    const jwt = new JwtService({ secret: 's', signOptions: { expiresIn: '5m', notBefore: 0 } });
    const token = await jwt.signAsync({ sub: 'a' });
    const payload = await jwt.verifyAsync(token);
    expect(payload.sub).toBe('a');
    expect(await jwt.decode(token)).toMatchObject({ sub: 'a' });
    expect(await jwt.decode('not-a-jwt')).toBeNull();
  });

  test('RS256 private/public key sign + verify', async () => {
    // Generate an RSA key pair with WebCrypto (no external files).
    const { publicKey, privateKey } = await crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['sign', 'verify']
    );
    const pkcs8 = await crypto.subtle.exportKey('pkcs8', privateKey);
    const spki = await crypto.subtle.exportKey('spki', publicKey);
    const toPem = (buf: ArrayBuffer, label: string) => {
      const b64 = Buffer.from(buf).toString('base64').match(/.{1,64}/g)!.join('\n');
      return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----`;
    };
    const jwt = new JwtService({ privateKey: toPem(pkcs8, 'PRIVATE KEY'), publicKey: toPem(spki, 'PUBLIC KEY') });
    const token = await jwt.sign({ sub: 'rsa-user' }, { algorithm: 'RS256' });
    const payload = await jwt.verify(token, { algorithms: ['RS256'] });
    expect(payload.sub).toBe('rsa-user');
    // verify with default algorithm falls back to RS256 for publicKey
    expect((await jwt.verify(token)).sub).toBe('rsa-user');
  });

  test('missing key configuration errors are descriptive', async () => {
    await expect(new JwtService({}).verify('x.y.z')).rejects.toThrow('No secret or public key configured');
    await expect(new JwtService({}).sign({})).rejects.toThrow('No secret or private key configured');
  });
});

describe('Auth decorators', () => {
  test('@Public and @Roles store metadata on methods and classes', () => {
    @Public()
    @Roles('admin', 'owner')
    class Ctrl {
      @Public()
      @Roles('user')
      open() {}
    }
    expect(Reflect.getMetadata(PUBLIC_METADATA, Ctrl)).toBe(true);
    expect(Reflect.getMetadata(ROLES_METADATA, Ctrl)).toEqual(['admin', 'owner']);
    expect(Reflect.getMetadata(PUBLIC_METADATA, Ctrl.prototype.open)).toBe(true);
    expect(Reflect.getMetadata(ROLES_METADATA, Ctrl.prototype.open)).toEqual(['user']);
    expect(PUBLIC_METADATA).toBe('auth:public');
    expect(ROLES_METADATA).toBe('auth:roles');
  });

  test('CurrentUser extracts the request user and optional property', () => {
    const request = { user: { id: 7, name: 'Ada', roles: ['admin'] } };
    const ctx = { switchToHttp: () => ({ getRequest: () => request }) };
    class C {
      me(@CurrentUser() user: any, @CurrentUser('name') name: any) { void user; void name; }
    }
    const meta = Reflect.getMetadata('orbit:route:params', C.prototype, 'me') as any[];
    const plain = meta.find((m) => m.index === 0);
    const named = meta.find((m) => m.index === 1);
    expect(plain.type).toBe('custom');
    expect(plain.data).toBeUndefined();
    expect(plain.factory(undefined, ctx)).toEqual(request.user);
    expect(named.data).toBe('name');
    expect(named.factory('name', ctx)).toBe('Ada');

    // context shape fallback: direct getRequest() and bare request
    expect(plain.factory(undefined, { getRequest: () => request })).toEqual(request.user);
    expect(plain.factory(undefined, request)).toEqual(request.user);
    expect(plain.factory(undefined, {})).toBeUndefined();
  });
});

describe('AuthGuard role and error paths', () => {
  test('rejects invalid Authorization formats and missing headers', async () => {
    const jwt = new JwtService({ secret: 'k' });
    const guard = new AuthGuard({ jwtService: jwt });

    await expect(guard.canActivate(ctxFor({ headers: new Headers() }))).rejects.toThrow('No token provided');
    await expect(guard.canActivate(ctxFor({ headers: new Headers({ authorization: 'Basic abc' }) }))).rejects.toThrow('No token provided');
    await expect(guard.canActivate(ctxFor({ headers: new Headers({ authorization: 'Bearer' }) }))).rejects.toThrow('No token provided');
    await expect(guard.canActivate(ctxFor({ headers: { Authorization: 'Bearer bad-token' } }))).rejects.toThrow('Invalid token');
    await expect(guard.canActivate(ctxFor({ headers: {} }))).rejects.toThrow('No token provided');
    await expect(guard.canActivate(ctxFor(null))).rejects.toThrow('No token provided');
  });

  test('role checks enforce method/class metadata and accept string role', async () => {
    const jwt = new JwtService({ secret: 'k' });
    const adminToken = await jwt.sign({ sub: '1', roles: ['admin'] });
    const stringRoleToken = await jwt.sign({ sub: '2', role: 'editor' });
    const guard = new AuthGuard({ jwtService: jwt });

    class C {
      @Roles('admin')
      adminOnly() {}
      open() {}
    }
    const handler = C.prototype.adminOnly;
    expect(await guard.canActivate(ctxFor({ headers: new Headers({ authorization: `Bearer ${adminToken}` }) }, handler, C))).toBe(true);
    await expect(guard.canActivate(ctxFor({ headers: new Headers({ authorization: `Bearer ${stringRoleToken}` }) }, handler, C))).rejects.toBeInstanceOf(ForbiddenException);

    @Roles('editor')
    class EditorClass {}
    expect(await guard.canActivate(ctxFor({ headers: new Headers({ authorization: `Bearer ${stringRoleToken}` }) }, () => {}, EditorClass))).toBe(true);
  });

  test('validateUser falsey rejects with Invalid user; public route bypasses validateUser; custom extractToken', async () => {
    const jwt = new JwtService({ secret: 'k' });
    const token = await jwt.sign({ sub: '9' });
    let calls = 0;
    const guard = new AuthGuard({
      jwtService: jwt,
      validateUser: async () => { calls++; return null; },
      extractToken: (req) => req.customToken ?? null,
    });
    await expect(guard.canActivate(ctxFor({ customToken: token }))).rejects.toThrow('Invalid user');
    expect(calls).toBe(1);

    class C {
      @Public()
      open() {}
    }
    expect(await guard.canActivate(ctxFor({}, C.prototype.open, C))).toBe(true);
    expect(calls).toBe(1);
  });

  test('user attachment falls back to defineProperty when a setter throws', async () => {
    const jwt = new JwtService({ secret: 'k' });
    const token = await jwt.sign({ sub: '3' });
    const guard = new AuthGuard({ jwtService: jwt });
    class RequestLike {
      headers = new Headers({ authorization: `Bearer ${token}` });
      private _user: any;
      get user() { return this._user; }
      set user(_value: any) { throw new TypeError('setter blocked'); }
    }
    const request = new RequestLike();
    expect(await guard.canActivate(ctxFor(request))).toBe(true);
    expect((request as any).user).toMatchObject({ sub: '3' });

    // Truly frozen request: user assignment is impossible and must not throw
    const frozen = Object.freeze({ headers: new Headers({ authorization: `Bearer ${token}` }) });
    expect(await guard.canActivate(ctxFor(frozen))).toBe(true);
    expect((frozen as any).user).toBeUndefined();
  });

  test('JwtAuthGuard standalone shorthands: JwtService instance, secret option, extractToken and validateUser', async () => {
    const jwt = new JwtService({ secret: 'standalone' });
    const token = await jwt.sign({ sub: '5' });

    const direct = new JwtAuthGuard(jwt);
    expect(await direct.canActivate(ctxFor({ headers: new Headers({ authorization: `Bearer ${token}` }) }))).toBe(true);

    const withSecret = new JwtAuthGuard({ secret: 'standalone', extractToken: (r) => r.headers.get('x-token') });
    expect(await withSecret.canActivate(ctxFor({ headers: new Headers({ 'x-token': token }) }))).toBe(true);

    const validating = new JwtAuthGuard({ jwtService: jwt, validateUser: async (p) => ({ id: p.sub, roles: ['admin'] }) });
    const request: any = { headers: new Headers({ authorization: `Bearer ${token}` }) };
    expect(await validating.canActivate({ switchToHttp: () => ({ getRequest: () => request }) })).toBe(true);
    expect(request.user).toMatchObject({ id: '5' });

    // Empty context falls back to empty object request (no token)
    await expect(direct.canActivate({})).rejects.toBeInstanceOf(UnauthorizedException);
    // Unconfigured guard
    await expect(new JwtAuthGuard().canActivate(ctxFor({ headers: new Headers() }))).rejects.toThrow('JWT service is not configured');
  });
});