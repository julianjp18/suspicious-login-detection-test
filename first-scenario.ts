type LoginEvent = {
  userId: string;
  timestamp: number;
  ip: string;
};

type WindowEvent = {
  timestamp: number;
  ip: string;
};

export function findSuspiciousUsers(events: LoginEvent[]): string[] {
  const WINDOW = 60;
  const byUser = new Map<string, LoginEvent[]>();

  for (const e of events) {
    if (!byUser.has(e.userId)) byUser.set(e.userId, []);
    byUser.get(e.userId)!.push(e);
  }

  const result: string[] = [];

  for (const [userId, list] of byUser) {
    const q: WindowEvent[] = [];
    const counts = new Map<string, number>();
    let distinct = 0;
    let suspicious = false;

    for (const { timestamp, ip } of list) {
      q.push({ timestamp, ip });
      counts.set(ip, (counts.get(ip) ?? 0) + 1);

      if (counts.get(ip) === 1) distinct++;

      while (q[0] !== undefined && q[0].timestamp < timestamp - WINDOW) {
        const old = q.shift();
        if (old === undefined) break;

        const currentCount = counts.get(old.ip);
        if (currentCount === undefined) continue;

        counts.set(old.ip, currentCount - 1);
        if (counts.get(old.ip) === 0) {
          counts.delete(old.ip);
          distinct--;
        }
      }

      if (distinct >= 3) {
        suspicious = true;
        break;
      }
    }

    if (suspicious) result.push(userId);
  }

  return result;
}
