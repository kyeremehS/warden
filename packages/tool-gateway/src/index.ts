import type { Action } from "@warden/shared";

export type { Action };

export async function execute(action: Action): Promise<unknown> {
  throw new Error("tool gateway: not implemented");
}
