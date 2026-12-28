import { CallHandler, ExecutionContext, HttpException, HttpStatus, Injectable, NestInterceptor } from '@nestjs/common';
import { Observable, tap } from 'rxjs';

import { addressBucket, clientAddress, resolveClientIpHeader } from './clientAddress';
import { SignInLimiter } from './signInLimiter';

/**
 * Puts a password sign-in route behind the failed sign-in limits (see `SignInLimiter`).
 *
 * The account is the `email` in the request body and the address is the client's (see `clientAddress`).
 * A refused attempt never reaches the handler: it answers 429 with `Retry-After`, the same answer
 * whether or not the account exists, because the decision reads only the counts for what was submitted.
 * A handler that answers 401 has failed the attempt; one that returns has succeeded; any other error
 * (a fault, a malformed request) counts for nothing.
 */
@Injectable()
export class SignInLimitInterceptor implements NestInterceptor {
  private readonly trustedHeader = resolveClientIpHeader(process.env.CLIENT_IP_HEADER);

  constructor(private readonly limiter: SignInLimiter) {}

  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    const http = context.switchToHttp();
    const request = http.getRequest();
    const email = request?.body?.email;
    const decision = this.limiter.begin(
      typeof email === 'string' ? email : '',
      addressBucket(clientAddress(request, this.trustedHeader)),
    );

    if (!decision.allowed) {
      http.getResponse()?.setHeader?.('Retry-After', String(decision.retryAfterSeconds));
      throw new HttpException(
        {
          statusCode: HttpStatus.TOO_MANY_REQUESTS,
          message: 'Too many failed sign-in attempts. Try again later.',
          error: 'Too Many Requests',
          retryAfterSeconds: decision.retryAfterSeconds,
        },
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }

    const { attempt } = decision;
    return next.handle().pipe(
      tap({
        next: () => attempt.succeed(),
        error: (err) => {
          if (err instanceof HttpException && err.getStatus() === HttpStatus.UNAUTHORIZED) attempt.fail();
          else attempt.abandon();
        },
      }),
    );
  }
}
