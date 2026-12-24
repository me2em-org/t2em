/**
 * In-memory SenderBackend for self-hosted Node.js deployments.
 * 
 * This is a development/testing implementation that stores room codes
 * in memory. For production, use the Durable Object-based backend
 * (worker.ts) or implement a persistent storage adapter.
 */
import type { SenderBackend } from '../app.js';

export class InMemorySenderBackend implements SenderBackend {
  private readonly rooms = new Set<string>();

  async createRoom(code: string): Promise<boolean> {
    if (this.rooms.has(code)) {
      return false;
    }
    this.rooms.add(code);
    return true;
  }

  /** Clear all rooms — useful for testing. */
  clear(): void {
    this.rooms.clear();
  }

  /** Check if a room exists — useful for testing. */
  hasRoom(code: string): boolean {
    return this.rooms.has(code);
  }
}