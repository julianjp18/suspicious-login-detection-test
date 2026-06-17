import { findSuspiciousUsers } from "./first-scenario.js";

type LoginEvent = {
  userId: string;
  timestamp: number;
  ip: string;
};

type TestCase = {
  name: string;
  description: string;
  events: LoginEvent[];
  expected: string[];
};

const testCases: TestCase[] = [
  {
    name: "Problem statement example",
    description: "u1 uses 3 distinct IPs within 40 minutes; u2 only has 1 IP in its final window.",
    events: [
      { userId: "u1", timestamp: 10, ip: "1.1.1.1" },
      { userId: "u1", timestamp: 20, ip: "2.2.2.2" },
      { userId: "u1", timestamp: 50, ip: "3.3.3.3" },
      { userId: "u2", timestamp: 15, ip: "1.1.1.1" },
      { userId: "u2", timestamp: 100, ip: "2.2.2.2" },
    ],
    expected: ["u1"],
  },
  {
    name: "No suspicious users",
    description: "No user reaches 3 distinct IPs within 60 minutes.",
    events: [
      { userId: "u1", timestamp: 0, ip: "10.0.0.1" },
      { userId: "u1", timestamp: 30, ip: "10.0.0.2" },
      { userId: "u2", timestamp: 10, ip: "192.168.1.1" },
      { userId: "u2", timestamp: 80, ip: "192.168.1.2" },
    ],
    expected: [],
  },
  {
    name: "3 IPs but outside window",
    description: "u1 has 3 IPs, but the first one falls out of the window before the third arrives.",
    events: [
      { userId: "u1", timestamp: 0, ip: "1.1.1.1" },
      { userId: "u1", timestamp: 10, ip: "2.2.2.2" },
      { userId: "u1", timestamp: 70, ip: "3.3.3.3" },
    ],
    expected: [],
  },
  {
    name: "Repeated same IP",
    description: "Multiple logins from the same IPs; only distinct IPs count.",
    events: [
      { userId: "u1", timestamp: 10, ip: "1.1.1.1" },
      { userId: "u1", timestamp: 15, ip: "1.1.1.1" },
      { userId: "u1", timestamp: 20, ip: "2.2.2.2" },
      { userId: "u1", timestamp: 25, ip: "2.2.2.2" },
      { userId: "u1", timestamp: 30, ip: "3.3.3.3" },
    ],
    expected: ["u1"],
  },
  {
    name: "Exact 60-minute window",
    description: "3 IPs at t=0, t=30, and t=60; the window includes all three.",
    events: [
      { userId: "u1", timestamp: 0, ip: "10.0.0.1" },
      { userId: "u1", timestamp: 30, ip: "10.0.0.2" },
      { userId: "u1", timestamp: 60, ip: "10.0.0.3" },
    ],
    expected: ["u1"],
  },
  {
    name: "Multiple suspicious users",
    description: "u1 and u3 trigger the rule; u2 does not.",
    events: [
      { userId: "u1", timestamp: 5, ip: "1.1.1.1" },
      { userId: "u1", timestamp: 10, ip: "2.2.2.2" },
      { userId: "u1", timestamp: 15, ip: "3.3.3.3" },
      { userId: "u2", timestamp: 0, ip: "8.8.8.8" },
      { userId: "u2", timestamp: 90, ip: "8.8.4.4" },
      { userId: "u3", timestamp: 100, ip: "172.16.0.1" },
      { userId: "u3", timestamp: 110, ip: "172.16.0.2" },
      { userId: "u3", timestamp: 120, ip: "172.16.0.3" },
    ],
    expected: ["u1", "u3"],
  },
  {
    name: "Just below suspicious threshold",
    description: "u1 only has 2 distinct IPs in any 60-minute window.",
    events: [
      { userId: "u1", timestamp: 0, ip: "1.1.1.1" },
      { userId: "u1", timestamp: 30, ip: "2.2.2.2" },
      { userId: "u1", timestamp: 100, ip: "1.1.1.1" },
    ],
    expected: [],
  },
  {
    name: "Third IP at window edge",
    description: "The third IP arrives at t=60 while the other two are still inside the window.",
    events: [
      { userId: "u1", timestamp: 0, ip: "1.1.1.1" },
      { userId: "u1", timestamp: 59, ip: "2.2.2.2" },
      { userId: "u1", timestamp: 60, ip: "3.3.3.3" },
    ],
    expected: ["u1"],
  },
  {
    name: "Single event per user",
    description: "One login per user is never suspicious.",
    events: [
      { userId: "u1", timestamp: 10, ip: "1.1.1.1" },
      { userId: "u2", timestamp: 20, ip: "2.2.2.2" },
      { userId: "u3", timestamp: 30, ip: "3.3.3.3" },
    ],
    expected: [],
  },
  {
    name: "Empty list",
    description: "With no events, there are no suspicious users.",
    events: [],
    expected: [],
  },
];

function sameResult(actual: string[], expected: string[]): boolean {
  const sort = (ids: string[]) => [...ids].sort();
  const a = sort(actual);
  const e = sort(expected);

  return a.length === e.length && a.every((id, index) => id === e[index]);
}

let passed = 0;

for (const testCase of testCases) {
  const result = findSuspiciousUsers(testCase.events);
  const ok = sameResult(result, testCase.expected);

  if (ok) passed++;

  console.log(`${ok ? "✓" : "✗"} ${testCase.name}`);
  console.log(`  ${testCase.description}`);
  console.log(`  Events: ${testCase.events.length}`);
  console.log(`  Expected: [${testCase.expected.join(", ")}]`);
  console.log(`  Result: [${result.join(", ")}]`);
  console.log("");
}

console.log(`Summary: ${passed}/${testCases.length} tests passed`);
