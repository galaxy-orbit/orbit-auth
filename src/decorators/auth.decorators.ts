import 'reflect-metadata';
import { createParamDecorator } from '@galaxy-stack/orbit-core';
import { PUBLIC_METADATA, ROLES_METADATA } from '../guards/auth.guard';

export function Public(): MethodDecorator & ClassDecorator {
  return (target: any, propertyKey?: string | symbol, descriptor?: PropertyDescriptor) => {
    if (propertyKey) {
      Reflect.defineMetadata(PUBLIC_METADATA, true, target[propertyKey]);
    } else {
      Reflect.defineMetadata(PUBLIC_METADATA, true, target);
    }
    return descriptor as any;
  };
}

export function Roles(...roles: string[]): MethodDecorator & ClassDecorator {
  return (target: any, propertyKey?: string | symbol, descriptor?: PropertyDescriptor) => {
    if (propertyKey) {
      Reflect.defineMetadata(ROLES_METADATA, roles, target[propertyKey]);
    } else {
      Reflect.defineMetadata(ROLES_METADATA, roles, target);
    }
    return descriptor as any;
  };
}

/** Kept for backwards compatibility; CurrentUser now uses createParamDecorator metadata. */
export const CURRENT_USER_METADATA = 'auth:currentUser';

/**
 * Injects the authenticated user (or a property of it: @CurrentUser('id')).
 * Implemented with the core param-decorator factory so the Orbit pipeline
 * resolves it like any built-in parameter decorator.
 */
export const CurrentUser: (data?: string) => ParameterDecorator = createParamDecorator(
  (data: unknown, ctx: any) => {
    const request = typeof ctx?.switchToHttp === 'function'
      ? ctx.switchToHttp().getRequest()
      : typeof ctx?.getRequest === 'function'
        ? ctx.getRequest()
        : ctx;
    const user = request?.user;
    if (data === undefined || data === null) return user;
    return typeof data === 'string' ? user?.[data] : user;
  }
);
