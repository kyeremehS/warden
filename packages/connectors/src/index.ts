import type { Event } from "@warden/shared";

export type { Event };

export async function pull(_source: string): Promise<Event[]> {
  throw new Error("connectors: not implemented");
}
