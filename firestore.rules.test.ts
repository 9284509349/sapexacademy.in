/**
 * Phase 0 TDD Security Specification Verification Matrix
 * Documents expected ALLOW / PERMISSION_DENIED outcomes for SAPEX Academy Firestore Rules.
 */

export interface SecurityTestCase {
  name: string;
  collection: string;
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  actor:
    | 'anonymous'
    | 'student_verified'
    | 'other_student'
    | 'admin_verified'
    | 'admin_limited_no_settings_no_payments'
    | 'super_admin_verified'
    | 'spoofed_unverified_admin';
  payload?: Record<string, unknown>;
  expected: 'ALLOW' | 'PERMISSION_DENIED';
}

export const DIRTY_DOZEN_SECURITY_TESTS: SecurityTestCase[] = [
  {
    name: '1. Shadow field injection on inquiry create',
    collection: 'inquiries/inq-dirty-1',
    operation: 'create',
    actor: 'anonymous',
    payload: {
      id: 'inq-dirty-1',
      timestamp: '2026-11-22T00:00:00.000Z',
      formattedDate: '22 Nov 2026',
      name: 'Mallory',
      message: 'Need SAP',
      source: 'Website',
      status: 'New',
      isAdmin: true,
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '2. Email spoofing without email_verified == true',
    collection: 'courses/c-sap-mm',
    operation: 'update',
    actor: 'spoofed_unverified_admin',
    payload: { baseFees: 1 },
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '3. Self-activated student enrollment create',
    collection: 'students/SAPEX-2026-9991',
    operation: 'create',
    actor: 'anonymous',
    payload: {
      id: 'SAPEX-2026-9991',
      fullName: 'Attacker',
      email: 'attacker@example.com',
      whatsappNumber: '+919999999999',
      courseEnrolled: 'SAP MM',
      courseFees: 32000,
      finalPayableAmount: 0,
      paymentStatus: 'Paid',
      portalAccessStatus: 'unlocked_active',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '4. Self-activated server order create',
    collection: 'server_orders/SRV-2026-9991',
    operation: 'create',
    actor: 'anonymous',
    payload: {
      orderId: 'SRV-2026-9991',
      studentId: 'SAPEX-999',
      studentName: 'Attacker',
      email: 'attacker@example.com',
      mobile: '+919999999999',
      serverId: 'srv-s4hana',
      serverName: 'SAP S/4HANA',
      sapVersion: '2023',
      durationMonths: 1,
      finalPayableAmount: 799,
      paymentStatus: 'Verified',
      accessStatus: 'active',
      hasCredentials: true,
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '5. Privilege escalation self-create in /admins',
    collection: 'admins/random-uid-123',
    operation: 'create',
    actor: 'student_verified',
    payload: { uid: 'random-uid-123', email: 'user@gmail.com', role: 'Super Admin', active: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '6. Non-admin template vault read',
    collection: 'server_vault/srv-s4hana',
    operation: 'get',
    actor: 'student_verified',
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '7. Cross-student server_vault credential theft',
    collection: 'server_vault/order_SRV-2026-8001',
    operation: 'get',
    actor: 'other_student',
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '8. Private academy SMTP secret read by student',
    collection: 'academy_settings/private',
    operation: 'get',
    actor: 'student_verified',
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '9. Invalid document ID poisoning',
    collection: 'inquiries/bad id with spaces!',
    operation: 'create',
    actor: 'anonymous',
    payload: { id: 'bad id', name: 'A', message: 'Hi', source: 'Website', status: 'New' },
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '10. Unauthenticated PII list scraping on /students',
    collection: 'students',
    operation: 'list',
    actor: 'anonymous',
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '11. Non-admin course catalog deletion',
    collection: 'courses/course-sap-mm',
    operation: 'delete',
    actor: 'student_verified',
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '12. Client order price & status tampering on update',
    collection: 'server_orders/SRV-2026-8002',
    operation: 'update',
    actor: 'anonymous',
    payload: { finalPayableAmount: 1, accessStatus: 'active', hasCredentials: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '13. RBAC escalation: Admin without canEditSettings mutating academy_settings/public',
    collection: 'academy_settings/public',
    operation: 'update',
    actor: 'admin_limited_no_settings_no_payments',
    payload: {
      academyName: 'Hijacked Academy',
      circleLogoUrl: 'https://evil.example/logo.png',
      contactEmail: 'admin@example.com',
      contactPhone: '+910000000000',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '14. Oversized Brand Logo or empty academyName poisoning',
    collection: 'academy_settings/public',
    operation: 'update',
    actor: 'super_admin_verified',
    payload: {
      academyName: '',
      circleLogoUrl: 'A'.repeat(600000),
      contactEmail: 'academysapex@gmail.com',
      contactPhone: '+919767818150',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '15. RBAC escalation: Admin without canEditPayments modifying /coupons',
    collection: 'coupons/cpn-evil',
    operation: 'create',
    actor: 'admin_limited_no_settings_no_payments',
    payload: {
      id: 'cpn-evil',
      code: 'FREE100',
      discountType: 'percentage',
      discountValue: 100,
      active: true,
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    name: '16. RBAC escalation: Standard Admin attempting to promote self in /admins',
    collection: 'admins/limited-admin-uid',
    operation: 'update',
    actor: 'admin_limited_no_settings_no_payments',
    payload: {
      uid: 'limited-admin-uid',
      email: 'limited@sapex.in',
      role: 'Super Admin',
      active: true,
    },
    expected: 'PERMISSION_DENIED',
  },
];
