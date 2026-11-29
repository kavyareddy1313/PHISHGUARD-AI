/**
 * Curated benchmark dataset of real-world phishing attacks, Quishing, Fake Invoices, and Benign communications
 */

module.exports = [
  {
    id: 'em-101',
    sender: 'security-alert@paypal-verification-center.top',
    senderName: 'PayPal Security Department',
    recipient: 'user@personal-inbox.com',
    subject: 'URGENT: Your PayPal Account Has Been Suspended - Verify Identity Immediately',
    body: `Dear Valued Customer,\n\nWe recently detected multiple unauthorized login attempts to your PayPal account from an unrecognized IP address in Bucharest, Romania. For your security, your account privileges, card transactions, and balance transfers have been suspended temporarily.\n\nImmediate action is required within 24 hours to prevent permanent account closure. Please verify your identity and confirm your debit card and Social Security Number at our secured portal below:\n\nhttp://192.168.1.105/paypal-auth/verify\n\nIf you do not confirm within 24 hours, all existing funds will be forfeited.\n\nSincerely,\nPayPal Fraud Prevention Team`,
    urls: ['http://192.168.1.105/paypal-auth/verify'],
    attachments: [],
    receivedAt: new Date(Date.now() - 1000 * 60 * 10).toISOString(),
    isRead: false,
    isQuarantined: true
  },
  {
    id: 'em-102',
    sender: 'mfa-security@microsoft-authenticator-portal.click',
    senderName: 'Microsoft Security Desk',
    recipient: 'user@personal-inbox.com',
    subject: 'Action Required: Scan your new Microsoft 2FA QR Code to retain Outlook Access',
    body: `Hello Team Member,\n\nOur corporate IT infrastructure is transitioning to mandatory enhanced multi-factor authentication. Your existing password token will expire in 2 hours.\n\nPlease scan the QR code below using your mobile phone camera or Microsoft Authenticator app to register your mobile device immediately:\n\n[QR-CODE ATTACHED: scan the QR code to verify and activate 2FA token on mobile]\n\nAlternatively visit: https://pages.dev/microsoft-mfa-verify/login\n\nFailure to scan the QR code before the deadline will lock your enterprise mailbox.\n\nCorporate IT Helpdesk`,
    urls: ['https://pages.dev/microsoft-mfa-verify/login'],
    attachments: [
      { name: 'MFA_Enrollment_QR.png', size: '42 KB', type: 'image/png' }
    ],
    receivedAt: new Date(Date.now() - 1000 * 60 * 25).toISOString(),
    isRead: false,
    isQuarantined: true
  },
  {
    id: 'em-103',
    sender: 'billing-renewals@geeksquad-customer-invoicing.xyz',
    senderName: 'Geek Squad Support',
    recipient: 'user@personal-inbox.com',
    subject: 'Invoice #GS-884920: Auto-Renewal debited $499.00 USD for Total Tech Support',
    body: `Dear Customer,\n\nThank you for choosing Geek Squad Protection! Your annual membership auto-renewal of $499.00 has been debited from your registered card.\n\nTransaction Details:\n- Product: Geek Squad Total Tech Support (1 Year)\n- Amount: $499.00 USD\n- Status: Completed\n\nIf you did NOT authorize this transaction or wish to cancel your subscription and claim a full refund, please call our toll-free customer dispute desk immediately at +1-800-555-0199 or review the attached invoice.\n\nAttached: Invoice_GS_884920.pdf.exe\n\nGeek Squad Billing Department`,
    urls: [],
    attachments: [
      { name: 'Invoice_GS_884920.pdf.exe', size: '315 KB', type: 'application/octet-stream' }
    ],
    receivedAt: new Date(Date.now() - 1000 * 60 * 45).toISOString(),
    isRead: false,
    isQuarantined: true
  },
  {
    id: 'em-104',
    sender: 'tracking-update@dhl-express-logistics.xyz',
    senderName: 'DHL International Express',
    recipient: 'user@personal-inbox.com',
    subject: 'Delivery Failed: Parcel #DHL-994821 requires customs payment receipt',
    body: `Hello Customer,\n\nYour courier shipment #DHL-994821 is currently held at our central sorting facility due to unpaid import duty fees ($2.50 USD).\n\nPlease download your official clearance receipt attached as ShippingReceipt_DHL.zip and complete the payment verification before 5:00 PM today, otherwise the package will be returned to the origin sender.\n\nTrack parcel live at: http://dhl-express-tracking-portal.club/auth\n\nDHL Worldwide Courier Services`,
    urls: ['http://dhl-express-tracking-portal.club/auth'],
    attachments: [
      { name: 'ShippingReceipt_DHL.zip', size: '248 KB', type: 'application/zip' }
    ],
    receivedAt: new Date(Date.now() - 1000 * 60 * 75).toISOString(),
    isRead: false,
    isQuarantined: true
  },
  {
    id: 'em-105',
    sender: 'notifications@github.com',
    senderName: 'GitHub Notifications',
    recipient: 'user@personal-inbox.com',
    subject: '[GitHub] Pull request #42 merged into main: "Add high-speed caching for API responses"',
    body: `Hi developer,\n\nYour pull request #42 ("Add high-speed caching for API responses") has been successfully reviewed and merged by maintainer alex-cloud.\n\nAll CI checks passed (14/14 tests passing). You can view the full commit log and deployment status at https://github.com/organization/repo/pull/42.\n\nBest regards,\nThe GitHub Team`,
    urls: ['https://github.com/organization/repo/pull/42'],
    attachments: [],
    receivedAt: new Date(Date.now() - 1000 * 60 * 120).toISOString(),
    isRead: true,
    isQuarantined: false
  },
  {
    id: 'em-106',
    sender: 'no-reply@accounts.google.com',
    senderName: 'Google Account Security',
    recipient: 'user@personal-inbox.com',
    subject: 'Security Alert: New login from Chrome on macOS',
    body: `Hi User,\n\nYour Google Account was just accessed from a new device: Chrome browser on macOS in Hyderabad, India.\n\nIf this was you, no action is needed. If you did not recognize this activity, please review your security settings directly in your official Google Account at https://myaccount.google.com/security.\n\nGoogle Security Team`,
    urls: ['https://myaccount.google.com/security'],
    attachments: [],
    receivedAt: new Date(Date.now() - 1000 * 60 * 180).toISOString(),
    isRead: true,
    isQuarantined: false
  }
];
