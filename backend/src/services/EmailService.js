/**
 * FishGuard AI - Email Management, Threat Intelligence & Multi-Account Real-Time IMAP Service
 */

const http = require('http');
const mockEmails = require('../data/mockEmails');
const PhishingAnalyzerEngine = require('./PhishingAnalyzerEngine');

class EmailService {
  constructor(io) {
    this.io = io;
    this.analyzer = new PhishingAnalyzerEngine();
    this.emails = [];

    // Multi-Account Management Storage
    this.accounts = [
      {
        id: 'acc-default',
        emailAddress: 'kavyasrireddy28@gmail.com',
        provider: 'Gmail',
        imapHost: 'imap.gmail.com',
        imapPort: 993,
        password: '',
        useTls: true,
        isAutoQuarantineEnabled: true,
        lastSyncTimestamp: null,
        syncStatus: 'Configured',
        isActive: true,
        addedAt: new Date().toISOString()
      }
    ];
    this.activeAccountId = 'acc-default';

    this.pollingTimer = null;
    this.seenMessageIds = new Set();

    // Initialize repository
    this.init();
  }

  async init() {
    console.log('[FishGuard-Backend] Initializing email repository with advanced threat models...');
    for (const raw of mockEmails) {
      const scanResult = await this.analyzer.analyze(raw);
      this.emails.push({
        ...raw,
        accountId: 'acc-default',
        scan: scanResult
      });
      this.seenMessageIds.add(raw.id);
    }
  }

  /**
   * Returns list of connected email accounts with passwords sanitized
   */
  getAccounts() {
    return this.accounts.map(acc => ({
      ...acc,
      password: acc.password ? '••••••••••••••••' : '',
      hasPassword: Boolean(acc.password),
      isActive: acc.id === this.activeAccountId
    }));
  }

  /**
   * Get active account config
   */
  getActiveAccount() {
    const acc = this.accounts.find(a => a.id === this.activeAccountId) || this.accounts[0];
    return acc ? {
      ...acc,
      password: acc.password ? '••••••••••••••••' : '',
      hasPassword: Boolean(acc.password)
    } : null;
  }

  /**
   * Add a new email account (Unlimited Multi-Account support)
   */
  addAccount(accountData) {
    if (!accountData.emailAddress) {
      throw new Error('Email address is required');
    }

    // Check if account already exists
    const existing = this.accounts.find(a => a.emailAddress.toLowerCase() === accountData.emailAddress.toLowerCase());
    if (existing) {
      // Update existing
      existing.provider = accountData.provider || existing.provider || 'Gmail';
      existing.imapHost = accountData.imapHost || existing.imapHost || 'imap.gmail.com';
      existing.imapPort = accountData.imapPort || existing.imapPort || 993;
      if (accountData.password && !accountData.password.includes('•')) {
        existing.password = accountData.password;
      }
      existing.useTls = accountData.useTls !== false;
      this.activeAccountId = existing.id;
      return existing;
    }

    const newId = 'acc-' + Date.now();
    const newAcc = {
      id: newId,
      emailAddress: accountData.emailAddress.trim(),
      provider: accountData.provider || 'Gmail',
      imapHost: accountData.imapHost || 'imap.gmail.com',
      imapPort: Number(accountData.imapPort) || 993,
      password: accountData.password || '',
      useTls: accountData.useTls !== false,
      isAutoQuarantineEnabled: accountData.isAutoQuarantineEnabled !== false,
      lastSyncTimestamp: null,
      syncStatus: 'Connected',
      isActive: true,
      addedAt: new Date().toISOString()
    };

    this.accounts.push(newAcc);
    this.activeAccountId = newId;
    return newAcc;
  }

  /**
   * Switch the active email account
   */
  switchAccount(accountId) {
    const acc = this.accounts.find(a => a.id === accountId);
    if (!acc) {
      throw new Error('Account not found');
    }
    this.activeAccountId = accountId;
    return this.getActiveAccount();
  }

  /**
   * Delete a connected account
   */
  deleteAccount(accountId) {
    if (this.accounts.length <= 1) {
      throw new Error('Cannot delete the only remaining account. Add another account first.');
    }
    this.accounts = this.accounts.filter(a => a.id !== accountId);
    if (this.activeAccountId === accountId) {
      this.activeAccountId = this.accounts[0].id;
    }
    return this.getAccounts();
  }

  // Get backwards-compatible syncConfig object
  get syncConfig() {
    const active = this.accounts.find(a => a.id === this.activeAccountId) || this.accounts[0];
    return active || {
      emailAddress: '',
      provider: 'Gmail',
      imapHost: 'imap.gmail.com',
      imapPort: 993,
      password: '',
      useTls: true,
      syncIntervalMinutes: 2,
      isAutoQuarantineEnabled: true,
      isLivePollingActive: false,
      lastSyncTimestamp: null,
      syncStatus: 'Configured'
    };
  }

  getAllEmails(filter = 'ALL', searchQuery = '', accountId = null) {
    let result = [...this.emails];

    // Filter by specific account if requested
    if (accountId && accountId !== 'ALL') {
      result = result.filter(e => e.accountId === accountId || (!e.accountId && accountId === this.activeAccountId));
    }

    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      result = result.filter(e =>
        (e.subject || '').toLowerCase().includes(q) ||
        (e.sender || '').toLowerCase().includes(q) ||
        (e.body || '').toLowerCase().includes(q)
      );
    }

    if (filter === 'PHISHING') {
      result = result.filter(e => e.scan && e.scan.verdict === 'PHISHING');
    } else if (filter === 'SUSPICIOUS') {
      result = result.filter(e => e.scan && e.scan.verdict === 'SUSPICIOUS');
    } else if (filter === 'SAFE') {
      result = result.filter(e => e.scan && e.scan.verdict === 'SAFE');
    } else if (filter === 'QUARANTINED') {
      result = result.filter(e => e.isQuarantined);
    } else if (filter === 'REAL') {
      result = result.filter(e => e.isRealEmail);
    }

    result.sort((a, b) => new Date(b.receivedAt || 0) - new Date(a.receivedAt || 0));
    return result;
  }

  getEmailById(id) {
    const email = this.emails.find(e => e.id === id);
    if (email) {
      email.isRead = true;
    }
    return email;
  }

  async processIncomingEmail(emailData) {
    const id = emailData.id || ('em-' + Date.now());
    const urls = emailData.urls || this.analyzer.extractUrls(emailData.body);
    const targetAccount = this.accounts.find(a => a.id === this.activeAccountId) || this.accounts[0];

    const emailPayload = {
      id,
      accountId: emailData.accountId || this.activeAccountId,
      sender: emailData.sender || 'unknown@domain.com',
      senderName: emailData.senderName || emailData.sender || 'Unknown Sender',
      recipient: emailData.recipient || targetAccount?.emailAddress || 'user@inbox.com',
      subject: emailData.subject || 'No Subject',
      body: emailData.body || '',
      urls,
      attachments: emailData.attachments || [],
      receivedAt: emailData.receivedAt || new Date().toISOString(),
      isRead: false,
      isQuarantined: false,
      isRealEmail: Boolean(emailData.isRealEmail)
    };

    // Deep multi-vector AI scan
    const scanResult = await this.analyzer.analyze(emailPayload);
    emailPayload.scan = scanResult;

    if (targetAccount?.isAutoQuarantineEnabled && scanResult.verdict === 'PHISHING') {
      emailPayload.isQuarantined = true;
    }

    // Prepend to feed
    this.emails.unshift(emailPayload);
    this.seenMessageIds.add(id);

    if (this.io) {
      this.io.emit('new-email', emailPayload);
      if (scanResult.verdict === 'PHISHING') {
        this.io.emit('threat-alert', {
          id: emailPayload.id,
          subject: emailPayload.subject,
          sender: emailPayload.sender,
          riskScore: scanResult.riskScore,
          isReal: emailPayload.isRealEmail,
          humanExplanation: scanResult.humanExplanation,
          message: emailPayload.isRealEmail 
            ? '🚨 REAL INBOX THREAT: Malicious phishing email detected in your inbox!'
            : 'CRITICAL: Phishing email detected and quarantined!'
        });
      }
    }

    return emailPayload;
  }

  /**
   * Syncs real emails from the currently active user account inbox
   */
  async syncRealEmails(limit = 10, targetAccountId = null) {
    const account = this.accounts.find(a => a.id === (targetAccountId || this.activeAccountId)) || this.accounts[0];

    if (!account || !account.emailAddress || !account.password) {
      throw new Error(`Please configure credentials for account '${account?.emailAddress || 'active account'}' with a Google App Password.`);
    }

    const { runImapBridge } = require('./ImapBridge');
    const result = await runImapBridge('fetch', {
      host: account.imapHost || 'imap.gmail.com',
      port: account.imapPort || 993,
      username: account.emailAddress,
      password: account.password,
      use_ssl: account.useTls !== false,
      folder: 'INBOX',
      limit
    });

    if (!result.success) {
      throw new Error(result.error || 'Failed to fetch emails from IMAP server');
    }

    const fetchedEmails = result.emails || [];

    // Process each fetched real email through the AI threat engine
    const newlyAdded = [];
    for (const rawEmail of fetchedEmails) {
      if (!this.seenMessageIds.has(rawEmail.id)) {
        const processed = await this.processIncomingEmail({
          ...rawEmail,
          accountId: account.id,
          isRealEmail: true
        });
        newlyAdded.push(processed);
      }
    }

    account.lastSyncTimestamp = new Date().toISOString();
    return {
      accountId: account.id,
      emailAddress: account.emailAddress,
      fetchedCount: fetchedEmails.length,
      newlyAnalyzed: newlyAdded.length,
      emails: newlyAdded
    };
  }

  toggleQuarantine(id) {
    const email = this.emails.find(e => e.id === id);
    if (!email) return null;
    email.isQuarantined = !email.isQuarantined;
    return email;
  }

  defangEmailLinks(id) {
    const email = this.emails.find(e => e.id === id);
    if (!email) return null;

    if (email.scan && email.scan.defangedUrls) {
      let defangedBody = email.body;
      email.urls.forEach((origUrl, idx) => {
        const safeUrl = email.scan.defangedUrls[idx] || origUrl;
        defangedBody = defangedBody.split(origUrl).join(safeUrl);
      });
      email.body = defangedBody;
      email.linksDefanged = true;
    }
    return email;
  }

  getAnalytics() {
    const total = this.emails.length;
    let phishingCount = 0;
    let suspiciousCount = 0;
    let safeCount = 0;
    let quarantinedCount = 0;
    let totalRisk = 0;
    let realEmailsCount = 0;

    const categoryBreakdown = {
      'Domain & Sender Spoofing': 0,
      'Malicious Links': 0,
      'Social Engineering': 0,
      'Credential Harvesting': 0,
      'Malicious Attachment': 0,
      'Quishing (QR Phishing)': 0
    };

    this.emails.forEach(e => {
      if (e.isRealEmail) realEmailsCount++;
      const verdict = e.scan ? e.scan.verdict : 'SAFE';
      if (verdict === 'PHISHING') phishingCount++;
      else if (verdict === 'SUSPICIOUS') suspiciousCount++;
      else safeCount++;

      if (e.isQuarantined) quarantinedCount++;
      if (e.scan) totalRisk += e.scan.riskScore;

      if (e.scan && e.scan.indicators) {
        e.scan.indicators.forEach(ind => {
          if (categoryBreakdown[ind.category] !== undefined) {
            categoryBreakdown[ind.category]++;
          }
        });
      }
    });

    const averageRisk = total > 0 ? Math.round(totalRisk / total) : 0;
    const threatDetectionRate = total > 0 ? Math.round(((phishingCount + suspiciousCount) / total) * 100) : 0;

    const activeAcc = this.getActiveAccount();

    return {
      totalEmailsScanned: total,
      realEmailsCount,
      phishingBlocked: phishingCount,
      suspiciousFlagged: suspiciousCount,
      benignVerified: safeCount,
      quarantinedCount,
      averageRiskScore: averageRisk,
      threatDetectionRate,
      categoryBreakdown,
      activeAccount: activeAcc,
      totalConnectedAccounts: this.accounts.length,
      syncConfig: activeAcc
    };
  }

  updateSyncConfig(newConfig) {
    const account = this.accounts.find(a => a.id === this.activeAccountId) || this.accounts[0];
    if (account) {
      if (newConfig.emailAddress) account.emailAddress = newConfig.emailAddress.trim();
      if (newConfig.provider) account.provider = newConfig.provider;
      if (newConfig.imapHost) account.imapHost = newConfig.imapHost;
      if (newConfig.imapPort) account.imapPort = Number(newConfig.imapPort);
      if (newConfig.password && !newConfig.password.includes('•')) {
        account.password = newConfig.password;
      }
      if (newConfig.useTls !== undefined) account.useTls = newConfig.useTls;
      if (newConfig.isAutoQuarantineEnabled !== undefined) {
        account.isAutoQuarantineEnabled = newConfig.isAutoQuarantineEnabled;
      }
      account.lastSyncTimestamp = new Date().toISOString();
    }

    return this.getActiveAccount();
  }
}

module.exports = EmailService;
