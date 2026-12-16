# Security Specification — Network Security Log Analyzer

## 1. Data Invariants
1. A `Workspace` belongs strictly to a single verified `ownerId` (`request.auth.uid`). No other user can read, list, create, modify, or delete it.
2. `FlowLog`, `Incident`, and `SavedReport` documents cannot exist without a valid parent `Workspace` owned by `request.auth.uid`.
3. `ownerId`, `workspaceId`, and `createdAt` are immutable once created.
4. All `createdAt` and `updatedAt` timestamps must match server `request.time`.
5. `User` profiles contain PII (`email`) and are strictly isolated to `request.auth.uid == userId`; collection-level `list` on `/users` is forbidden.
6. Every string field and array field has explicit upper bounds (`size() <= max`) to prevent resource exhaustion.
7. Updates on `Incident` status are strictly constrained to `['status', 'updatedAt']` via `affectedKeys().hasOnly(...)` and allowed enum values `['open', 'investigating', 'mitigated']`.

## 2. "Dirty Dozen" Adversarial Payloads
1. Unauthenticated read/write on `/workspaces/ws1` -> `PERMISSION_DENIED`
2. Unverified email user attempting to create `/workspaces/ws1` -> `PERMISSION_DENIED`
3. User B trying to read or list User A's `/users/userA` profile -> `PERMISSION_DENIED`
4. User A creating `/workspaces/ws1` with `ownerId: "userB"` (identity spoofing) -> `PERMISSION_DENIED`
5. Shadow field injection (`isAdmin: true`) in `/workspaces/ws1` create -> `PERMISSION_DENIED`
6. Forged client timestamp (`createdAt: 2020-01-01`) instead of `request.time` -> `PERMISSION_DENIED`
7. Oversized `flowId` (> 128 chars) or invalid characters (`../evil`) -> `PERMISSION_DENIED`
8. User B creating `/workspaces/wsA/flowLogs/f1` under User A's workspace -> `PERMISSION_DENIED`
9. Updating `Incident` to alter `srcIp` or `flowCount` alongside `status` -> `PERMISSION_DENIED`
10. Updating `Incident.status` to invalid enum `"deleted"` -> `PERMISSION_DENIED`
11. Unbounded `targetPorts` array (> 16 items) or non-integer element in `Incident` -> `PERMISSION_DENIED`
12. Querying `/workspaces` without `ownerId == request.auth.uid` filter -> `PERMISSION_DENIED`
