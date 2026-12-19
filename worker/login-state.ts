import { DurableObject } from "cloudflare:workers";
import type { AuthRequest } from "@cloudflare/workers-oauth-provider";
import type { Bindings } from "./config.ts";

export type LoginMethod = "github" | "cloudflare" | "passphrase";
export interface Attempt {
  request: AuthRequest;
  expiresAt: number;
  method?: LoginMethod;
  verifier?: string;
}

export class LoginState extends DurableObject<Bindings> {
  async start(request: AuthRequest): Promise<void> {
    const expiresAt = Date.now() + 300_000;
    await this.ctx.storage.put<Attempt>("attempt", { request, expiresAt });
    await this.ctx.storage.setAlarm(expiresAt);
  }

  async select(method: LoginMethod, verifier?: string): Promise<boolean> {
    return this.ctx.storage.transaction(async (tx) => {
      const attempt = await tx.get<Attempt>("attempt");
      if (!attempt || attempt.expiresAt <= Date.now() || attempt.method) return false;
      await tx.put("attempt", { ...attempt, method, verifier });
      return true;
    });
  }

  async consume(method: LoginMethod): Promise<Attempt | undefined> {
    return this.ctx.storage.transaction(async (tx) => {
      const attempt = await tx.get<Attempt>("attempt");
      if (attempt?.method !== method || attempt.expiresAt <= Date.now()) return undefined;
      await tx.delete("attempt");
      return attempt;
    });
  }

  async takePassphraseAttempt(): Promise<boolean> {
    return this.ctx.storage.transaction(async (tx) => {
      const now = Date.now();
      const key = "passphrase-window";
      const previous = await tx.get<{ time: number; used: number }>(key);
      const window = previous && now - previous.time < 300_000 ? previous : { time: now, used: 0 };
      if (window.used >= 5) return false;
      await tx.put(key, { ...window, used: window.used + 1 });
      return true;
    });
  }

  async alarm(): Promise<void> {
    await this.ctx.storage.deleteAll();
  }
}
