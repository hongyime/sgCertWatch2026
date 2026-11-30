// k6 load test for a critical read endpoint. Run: k6 run scripts/perf/k6-findings.js
// NOTE: k6 binary is not a Node dependency; install k6 separately (https://k6.io).
import http from "k6/http";
import { check } from "k6";

export const options = {
  vus: 50,
  duration: "30s",
  thresholds: {
    http_req_duration: ["p(99)<200"],
    http_req_failed: ["rate<0.01"],
    checks: ["rate>0.99"]
  }
};

const base = __ENV.BASE_URL || "https://sgcertwatch.vercel.app";

export default function () {
  const res = http.get(`${base}/api/findings?limit=50&view=watch`);
  check(res, { "status 200": r => r.status === 200 });
}
