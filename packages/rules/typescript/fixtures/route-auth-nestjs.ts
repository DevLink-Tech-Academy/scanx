// scanx-fixture-ignore: *.csrf-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates route-missing-authz, route-unauthenticated and rate-limit-missing)
// Depth parity (phase 5): NestJS controller methods with no @UseGuards and no global guard.
import { Body, Controller, Delete, Get, Param, Post, Put, UseGuards } from "@nestjs/common";
import { AuthGuard } from "@nestjs/passport";
import { Throttle, ThrottlerGuard } from "@nestjs/throttler";
declare class JwtAuthGuard {}
declare class RolesGuard {}
declare function Roles(...r: string[]): any;

@Controller("orders")
export class OrdersController {
  @Post()
  create(@Body() dto: any) { return dto; } // expect-finding: js.route-missing-authz covers: NestJS

  @Delete(":id")
  remove(@Param("id") id: string) { return id; } // expect-finding: js.route-missing-authz covers: NestJS

  @Put(":id")
  @UseGuards(JwtAuthGuard)
  update(@Param("id") id: string, @Body() dto: any) { return dto; }

  @Get()
  list() { return []; }
}

@Controller("admin")
export class AdminController {
  @Get("users")
  users() { return []; } // expect-finding: js.route-unauthenticated covers: NestJS

  @Get("settings")
  @UseGuards(AuthGuard("jwt"), RolesGuard)
  @Roles("admin")
  settings() { return {}; }
}

// A class-level guard covers every method.
@Controller("account")
@UseGuards(JwtAuthGuard)
export class AccountController {
  @Get()
  me() { return {}; }

  @Post("delete")
  remove() { return 1; }
}

@Controller("auth")
export class AuthController {
  @Post("login")
  login(@Body() dto: any) { return dto; } // expect-finding: js.rate-limit-missing covers: NestJS

  @Post("reset-password")
  @Throttle({ default: { limit: 3, ttl: 60000 } })
  reset(@Body() dto: any) { return dto; }

  @Post("forgot")
  @UseGuards(ThrottlerGuard)
  forgot(@Body() dto: any) { return dto; }
}

// An ordinary (non-controller) class with same-named decorators is not a route.
declare function Post(): any;
export class Mailer {
  @Post()
  send(to: string) { return to; }
}
