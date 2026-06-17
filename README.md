# Suspicious Login Detection

TypeScript solution for detecting users who log in from **3 or more distinct IP addresses within any 60-minute window**.

## Problem

Given a chronologically ordered list of login events:

```ts
{
  userId: string;
  timestamp: number; // minutes
  ip: string;
}
```

A user is **suspicious** if they use 3 different IPs within any rolling 60-minute window. Repeated logins from the same IP count only once per window.

### Example

**Input**

```ts
[
  { userId: "u1", timestamp: 10, ip: "1.1.1.1" },
  { userId: "u1", timestamp: 20, ip: "2.2.2.2" },
  { userId: "u1", timestamp: 50, ip: "3.3.3.3" },
  { userId: "u2", timestamp: 15, ip: "1.1.1.1" },
  { userId: "u2", timestamp: 100, ip: "2.2.2.2" },
]
```

**Output**

```ts
["u1"]
```

`u1` is suspicious because three distinct IPs appear between timestamps 10 and 50. `u2` is not, because at timestamp 100 its 60-minute window only contains one IP.

## Project structure

```
tech-test-1/
├── first-scenario.ts   # Core algorithm (findSuspiciousUsers)
├── index.ts            # Entry point with test cases
├── package.json
├── tsconfig.json
└── README.md
```

## Getting started

### Prerequisites

- Node.js 18+
- npm

### Install

```bash
npm install
```

### Run

```bash
npm start
```

### Development (watch mode)

```bash
npm run dev
```

## Algorithm

The solution uses a **sliding window per user**:

1. Group events by `userId`.
2. For each user, maintain a queue of events inside the current 60-minute window.
3. Track distinct IPs with a frequency map.
4. When a new event arrives, remove expired events from the front of the queue.
5. If distinct IPs reach 3 or more, mark the user as suspicious.

### Complexity

| Metric | Complexity |
|--------|------------|
| Time   | O(n) — each event is added and removed at most once |
| Space  | O(n) — worst case when all events fall inside one window |

## Test cases

`index.ts` includes 10 scenarios:

- Problem statement example
- No suspicious users
- 3 IPs but outside window
- Repeated same IP
- Exact 60-minute window
- Multiple suspicious users
- Just below suspicious threshold
- Third IP at window edge
- Single event per user
- Empty list

Each test prints its name, description, expected result, and actual result.

## API

```ts
import { findSuspiciousUsers } from "./first-scenario.js";

const suspiciousUsers = findSuspiciousUsers(events);
// => string[]
```

## Notes

- Input events are expected in chronological order.
- Timestamps are treated as minutes.
- The window is inclusive: `[timestamp - 60, timestamp]`.
