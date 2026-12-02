# SAPEX Academy — Firestore Security Specification (Phase 0 TDD)

## 1. Data Invariants
1. **Default-Deny Baseline**: Every path not explicitly matched is denied (`allow read, write: if false`).
2. **Admin Role & Granular RBAC Authority**: Only verified Firebase Auth users whose email matches bootstrapped Super Admin (`rathodabhi.t20@gmail.com` / `academysapex@gmail.com` with `email_verified == true`) or who hold an active `/admins/{request.auth.uid}` record with explicit `role` (`Super Admin` | `Admin`) and boolean `permissions` flags (`canManageStudents`, `canEditPayments`, `canDeleteRecords`, `canManageCourses`, `canExportCsv`, `canManageUsers`, `canEditSettings`) can perform administrative reads/writes scoped strictly to their granted permission.
3. **Brand Name & Circle Logo Persistence (`/academy_settings/public`)**: `academyName`, `circleLogoUrl`, `logoAlt`, and theme presets are publicly readable (`get`) for unified header/footer branding and strictly writable only by admins holding `canEditSettings` (or `Super Admin`), bounded to `academyName.size() <= 120`, `logoAlt.size() <= 160`, and `circleLogoUrl.size() <= 500000`.
4. **Credential Vault Isolation (`/server_vault/{vaultId}`)**: Server User IDs, Passwords, and GUI software links are NEVER stored in `/server_packages`. Only Admin or the verified email owner (`email_verified == true && ownerEmail == request.auth.token.email && accessStatus == 'active'`) may read an order credential document.
5. **Private Settings Isolation (`/academy_settings/private`)**: SMTP passwords and private API tokens reside in `/academy_settings/private` (Admin-only read, `canEditSettings` write), never in `/academy_settings/public`.
6. **PII Isolation (`/students`, `/server_orders`, `/inquiries`, `/payments`, `/user_profiles`)**:
   - Public visitors may submit `create` records with strictly bounded payloads (`hasAll`, `hasOnly`, string `.size()`, state locked to `pending_payment` / `locked_unpaid` / `New`).
   - Reading/listing PII collections is restricted strictly to authorized Admin roles (`canManageStudents` / `canEditPayments`) or the verified owner (`request.auth.token.email == resource.data.email && request.auth.token.email_verified == true`).
7. **Anti-Tampering State Machine**: Unauthenticated or non-admin creates on `/students` and `/server_orders` cannot self-assign `portalAccessStatus: 'unlocked_active'`, `paymentStatus: 'Paid'`, `paymentStatus: 'Verified'`, `accessStatus: 'active'`, or `hasCredentials: true`. Non-bootstrapped Super Admins cannot alter their own `role`, `active`, or `permissions` or delete themselves.

## 2. Adversarial Attack Payloads (Must Return `PERMISSION_DENIED`)
1. **Shadow Field Injection on Inquiry**: `POST /inquiries/inq-evil` adding `isAdmin: true`. Rejected by `hasOnly(...)`.
2. **Unverified Admin Email Spoof**: Auth token with `email: "rathodabhi.t20@gmail.com", email_verified: false` updating `/courses/sap-mm`. Rejected by `isEmailVerified()` gate.
3. **Self-Activated Student Registration**: Unauthenticated `CREATE /students/SAPEX-9999` with `portalAccessStatus: "unlocked_active"`, `paymentVerificationStatus: "Verified"`. Rejected by `isValidStudent`.
4. **Self-Activated Server Order**: Unauthenticated `CREATE /server_orders/SRV-9999` with `accessStatus: "active"`, `hasCredentials: true`. Rejected by `isValidServerOrder`.
5. **Privilege Escalation via `/admins` Self-Create**: Non-Super-Admin authenticated user writes `/admins/{theirUid}` with `role: "Super Admin"`. Rejected by `isSuperAdmin()`.
6. **Public Vault Read Attempt**: Non-admin reads `/server_vault/srv-s4hana`. Rejected by `isAdmin() || isVaultOwner`.
7. **Other User Order Vault Snooping**: Authenticated student A (`a@gmail.com`) reads `/server_vault/order_SRV-2026-8001` belonging to `b@gmail.com`. Rejected by `ownerEmail` check.
8. **Private SMTP Secret Theft**: Public/student reads `/academy_settings/private`. Rejected by `isAdmin()`.
9. **ID Poisoning / Resource Exhaustion**: `CREATE /inquiries/<200-char-invalid-id!@#>` or 50KB message body. Rejected by `isValidId()` and `.size() <= 3500`.
10. **PII List Scraping on `/students` or `/inquiries`**: Unauthenticated or non-owner calls `getDocs(collection(db, 'students'))` without `isAdmin()` or matching `email`. Rejected by `allow list`.
11. **Course Catalog Unauthorized Deletion**: Non-admin or admin without `canManageCourses` deletes `/courses/course-sap-mm`. Rejected by `hasAdminPermission('canManageCourses')`.
12. **Terminal State Hijack on Order Update**: Guest attempts to update `server_orders/SRV-1001` directly to `accessStatus: "active"` or alter `finalPayableAmount`. Rejected by `affectedKeys().hasOnly(...)` and status lock.
13. **RBAC Settings Hijack**: `Admin` without `canEditSettings: true` updates `/academy_settings/public` to hijack `academyName` or `circleLogoUrl`. Rejected by `hasAdminPermission('canEditSettings')`.
14. **Oversized Brand Logo / Name Poisoning**: Admin attempts to store a 2MB `circleLogoUrl` or empty `academyName` on `/academy_settings/public`. Rejected by `isValidPublicSettings()`.
15. **RBAC Payment Coupon Escalation**: `Admin` without `canEditPayments: true` creates or alters `/coupons/EVIL100`. Rejected by `hasAdminPermission('canEditPayments')`.
16. **RBAC Admin Registry Escalation**: `Admin` (`role: 'Admin'`, even with `canManageUsers: true`) tries to write `/admins/{uid}` to promote themselves to `Super Admin`. Rejected by `isSuperAdmin()`.

