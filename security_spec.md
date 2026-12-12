# Har Storefront — Firestore Security Specification

## 1. Data Invariants
1. **Strict Ownership & PII Isolation**: `users/{userId}` and `wishlists/{userId}` documents may only be read, created, updated, or deleted when `request.auth.uid == userId` and `email_verified == true` for writes. User listing (`list`) is denied across `/users` and `/wishlists`.
2. **Self-Assigned Privilege Prevention**: `users/{userId}.role` MUST equal `'customer'` on creation and is immutable on update.
3. **Order Ownership & Terminal State Locking**: `orders/{orderId}` can only be created with `userId == request.auth.uid`, `status == 'processing'`, positive numeric totals (`total >= 0`), and `items` bounded `1..20`. Once an order reaches `'shipped'`, `'delivered'`, or `'cancelled'`, all client updates are rejected.
4. **Temporal & Path Integrity**: All path IDs (`userId`, `orderId`) must satisfy `^[a-zA-Z0-9_-]+$` (`<= 128` chars). `createdAt` is immutable and all `createdAt` / `updatedAt` fields must equal `request.time`.

## 2. Dirty Dozen Adversarial Payloads (Expected: PERMISSION_DENIED)
1. **Unauthenticated Profile Read**: Unauthenticated `GET /users/u1` -> Denied.
2. **Cross-User PII Read**: Signed in as `u2`, `GET /users/u1` -> Denied.
3. **Collection Enumeration**: Signed in as `u1`, `LIST /users` -> Denied.
4. **Privilege Escalation on Create**: Signed in as `u1`, `CREATE /users/u1` with `role: "admin"` -> Denied.
5. **Shadow Field Injection**: Signed in as `u1`, `CREATE /users/u1` with extra `isVip: true` -> Denied by `keys().hasOnly(...)`.
6. **Unverified Email Spoof**: Signed in with `email_verified: false`, `CREATE /users/u1` -> Denied.
7. **Oversized String DoS**: Signed in as `u1`, `UPDATE /users/u1` with `shippingAddress` length `2000` -> Denied.
8. **Cross-User Order Spoofing**: Signed in as `u1`, `CREATE /orders/ord_1` with `userId: "u2"` -> Denied.
9. **Terminal State Bypass**: Signed in as `u1`, `CREATE /orders/ord_2` with `status: "delivered"` -> Denied.
10. **Order Total Tampering After Shipped**: Signed in as `u1`, `UPDATE /orders/ord_3` (status `'shipped'`) -> Denied.
11. **Unbounded Array Exhaustion**: Signed in as `u1`, `UPDATE /wishlists/u1` with 100 `productIds` -> Denied.
12. **Timestamp Forgery**: Signed in as `u1`, `CREATE /orders/ord_4` with backdated `createdAt` -> Denied.
