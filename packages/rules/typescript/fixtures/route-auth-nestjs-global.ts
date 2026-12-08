// scanx-fixture-ignore: *.csrf-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates route-missing-authz, route-unauthenticated and rate-limit-missing)
// Depth parity (phase 5): global NestJS guards (APP_GUARD providers) cover every controller method (hardened).
import { Body, Controller, Get, Module, Post } from "@nestjs/common";
import { APP_GUARD } from "@nestjs/core";
import { ThrottlerGuard, ThrottlerModule } from "@nestjs/throttler";
declare class JwtAuthGuard {}

@Controller("orders")
export class OrdersController {
  @Post()
  create(@Body() dto: any) { return dto; }
}

@Controller("admin")
export class AdminController {
  @Get("users")
  users() { return []; }
}

@Controller("auth")
export class AuthController {
  @Post("login")
  login(@Body() dto: any) { return dto; }
}

@Module({
  imports: [ThrottlerModule.forRoot([{ ttl: 60000, limit: 10 }])],
  controllers: [OrdersController, AdminController, AuthController],
  providers: [
    { provide: APP_GUARD, useClass: JwtAuthGuard },
    { provide: APP_GUARD, useClass: ThrottlerGuard },
  ],
})
export class AppModule {}
