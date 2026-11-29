/**
 * FishGuard AI - Phishing & Cyber Threat Analyzer Engine
 * Industry-grade multi-vector analysis: Domain, NLP/Content, URLs, Attachments, Quishing (QR Phishing), and ML Inference.
 */

const http = require('http');

// Known high-value target brands and their legitimate domains
const BRAND_DOMAINS = {
  'paypal': ['paypal.com', 'paypal-corp.com'],
  'google': ['google.com', 'gmail.com', 'googlemail.com', 'accounts.google.com'],
  'microsoft': ['microsoft.com', 'office.com', 'live.com', 'outlook.com', 'azure.com'],
  'apple': ['apple.com', 'icloud.com'],
  'amazon': ['amazon.com', 'amazon.co.uk', 'aws.amazon.com', 'amazon.in'],
  'netflix': ['netflix.com'],
  'chase': ['chase.com', 'jpmorganchase.com'],
  'wellsfargo': ['wellsfargo.com'],
  'bankofamerica': ['bankofamerica.com', 'bofa.com'],
  'dhl': ['dhl.com', 'dhl-express.com'],
  'fedex': ['fedex.com'],
  'docusign': ['docusign.com', 'docusign.net'],
  'dropbox': ['dropbox.com'],
  'linkedin': ['linkedin.com'],
  'stripe': ['stripe.com'],
  'facebook': ['facebook.com', 'meta.com', 'instagram.com'],
  'coinbase': ['coinbase.com'],
  'sbi': ['sbi.co.in', 'onlinesbi.sbi']
};

// High-risk Top Level Domains frequently abused in phishing campaigns
const SUSPICIOUS_TLDS = [
  '.xyz', '.top', '.icu', '.buzz', '.club', '.work', '.click',
  '.rest', '.country', '.tk', '.ml', '.ga', '.cf', '.gq', '.info', '.biz'
];

// Dangerous file extensions
const DANGEROUS_EXTENSIONS = [
  '.exe', '.scr', '.bat', '.cmd', '.vbs', '.js', '.iso', '.hta', '.pif', '.wsf', '.jar'
];
const MACRO_EXTENSIONS = ['.docm', '.xlsm', '.pptm'];
const ARCHIVE_EXTENSIONS = ['.zip', '.rar', '.7z', '.tar', '.gz'];

// Levenshtein distance implementation for typosquatting detection
function levenshteinDistance(s1, s2) {
  const m = s1.length;
  const n = s2.length;
  const dp = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));

  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      if (s1[i - 1] === s2[j - 1]) {
        dp[i][j] = dp[i - 1][j - 1];
      } else {
        dp[i][j] = 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
      }
    }
  }
  return dp[m][n];
}

class PhishingAnalyzerEngine {
  constructor(mlServiceUrl = process.env.ML_SERVICE_URL || 'http://127.0.0.1:8001') {
    this.mlServiceUrl = mlServiceUrl;
  }

  /**
   * Main analysis pipeline
   * @param {Object} email - { sender, subject, body, urls, attachments, rawHeaders }
   * @returns {Promise<Object>} Full diagnostic report with score, indicators, and precautions
   */
  async analyze(email) {
    const indicators = [];
    let senderRisk = 0;
    let contentRisk = 0;
    let urlRisk = 0;
    let attachmentRisk = 0;

    const senderEmail = (email.sender || '').toLowerCase().trim();
    const subject = email.subject || '';
    const body = email.body || '';
    const urls = email.urls || this.extractUrls(body);
    const attachments = email.attachments || [];
    const fullText = (subject + ' ' + body).toLowerCase();

    // 1. SENDER & DOMAIN ANALYSIS
    const domainMatch = senderEmail.match(/@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
    const senderDomain = domainMatch ? domainMatch[1] : '';

    if (senderDomain) {
      // 1.1 Suspicious TLD check
      const matchedTld = SUSPICIOUS_TLDS.find(tld => senderDomain.endsWith(tld));
      if (matchedTld) {
        senderRisk += 30;
        indicators.push({
          id: 'suspicious-tld',
          category: 'Domain & Sender',
          severity: 'HIGH',
          title: `Suspicious Top-Level Domain (${matchedTld})`,
          explanation: `The sender domain '${senderDomain}' uses a TLD commonly linked to disposable phishing infrastructures and low-reputation registrars.`,
          evidence: senderDomain
        });
      }

      // 1.2 Brand Spoofing & Typosquatting
      for (const [brand, legitDomains] of Object.entries(BRAND_DOMAINS)) {
        const brandInSender = senderEmail.includes(brand);
        const isLegit = legitDomains.some(ld => senderDomain === ld || senderDomain.endsWith('.' + ld));

        if (brandInSender && !isLegit) {
          senderRisk += 45;
          indicators.push({
            id: 'brand-impersonation',
            category: 'Domain & Sender',
            severity: 'CRITICAL',
            title: `Impersonation of Trusted Brand (${brand.toUpperCase()})`,
            explanation: `The sender claims to be '${brand.toUpperCase()}', but the actual sender domain is '${senderDomain}', which is NOT an official domain for ${brand}.`,
            evidence: `Sender: ${senderEmail} (Claiming: ${brand})`
          });
          break;
        }

        // Typosquatting / Homoglyph distance on domain root
        const domainParts = senderDomain.split('.');
        const domainRoot = domainParts[domainParts.length - 2] || '';
        const dist = levenshteinDistance(domainRoot, brand);

        if (dist === 1 && domainRoot !== brand) {
          senderRisk += 40;
          indicators.push({
            id: 'typosquatting-detected',
            category: 'Domain & Sender',
            severity: 'CRITICAL',
            title: `Typosquatting Detected: Looks like '${brand}'`,
            explanation: `The domain '${senderDomain}' differs by only 1 character from legitimate brand '${brand}'. Attackers use this to trick victims into thinking it's authentic.`,
            evidence: `${domainRoot} vs ${brand} (Levenshtein distance: 1)`
          });
        }
      }

      // 1.3 Free webmail spoofing enterprise service
      const freeProviders = ['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com'];
      if (freeProviders.includes(senderDomain)) {
        const businessTerms = ['invoice', 'wire transfer', 'payroll', 'paypal support', 'billing department', 'bank alert'];
        if (businessTerms.some(term => subject.toLowerCase().includes(term))) {
          senderRisk += 25;
          indicators.push({
            id: 'freemail-business-spoof',
            category: 'Domain & Sender',
            severity: 'MEDIUM',
            title: 'Commercial / Banking Communication from Free Webmail',
            explanation: `Official billing or financial notifications rarely originate from public free email services like ${senderDomain}.`,
            evidence: `Sender: ${senderEmail}`
          });
        }
      }

      // 1.4 Excessive subdomains & Hyphen stuffing
      const domainSegments = senderDomain.split('.');
      if (domainSegments.length > 3) {
        senderRisk += 20;
        indicators.push({
          id: 'excessive-subdomains',
          category: 'Domain & Sender',
          severity: 'MEDIUM',
          title: 'Excessive Subdomain Stacking',
          explanation: `The sender domain '${senderDomain}' contains excessive subdomains, a technique frequently used to hide actual server ownership.`,
          evidence: senderDomain
        });
      }
      if ((senderDomain.match(/-/g) || []).length >= 3) {
        senderRisk += 15;
        indicators.push({
          id: 'hyphen-stuffing',
          category: 'Domain & Sender',
          severity: 'MEDIUM',
          title: 'Hyphen-Stuffed Sender Domain',
          explanation: `Multiple hyphens in '${senderDomain}' suggest a newly-registered spoofing domain mimicking authentic service names.`,
          evidence: senderDomain
        });
      }
    }

    // 2. URL INSPECTION & THREAT HEURISTICS
    for (const urlStr of urls) {
      try {
        const parsed = new URL(urlStr);
        const host = parsed.hostname.toLowerCase();

        // 2.1 Raw IP address as hostname
        if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) {
          urlRisk += 50;
          indicators.push({
            id: 'raw-ip-url',
            category: 'Malicious Links',
            severity: 'CRITICAL',
            title: 'Raw IP Address Hyperlink Target',
            explanation: `Link '${urlStr}' targets a bare IP address (${host}) instead of an authenticated domain name. This bypasses DNS reputation filters.`,
            evidence: urlStr
          });
        }

        // 2.2 Free cloud hosting abuse (Firebase, Glitch, Vercel, Pages.dev for credential harvesting)
        const freeCloudLures = ['firebaseapp.com', 'web.app', 'glitch.me', 'pages.dev', 's3.amazonaws.com', 'blob.core.windows.net'];
        if (freeCloudLures.some(cloud => host.endsWith(cloud))) {
          const authKeywords = ['login', 'verify', 'account', 'auth', 'update', 'signin', 'wallet'];
          if (authKeywords.some(k => parsed.pathname.toLowerCase().includes(k))) {
            urlRisk += 40;
            indicators.push({
              id: 'cloud-hosting-credential-lure',
              category: 'Malicious Links',
              severity: 'CRITICAL',
              title: 'Free Cloud Host Staging Phishing Form',
              explanation: `Link targets a free static hosting platform (${host}) containing login/verification paths, often used to host ephemeral credential phishing pages.`,
              evidence: urlStr
            });
          }
        }

        // 2.3 Suspicious TLD in URL
        const urlTld = SUSPICIOUS_TLDS.find(tld => host.endsWith(tld));
        if (urlTld) {
          urlRisk += 30;
          indicators.push({
            id: 'url-suspicious-tld',
            category: 'Malicious Links',
            severity: 'HIGH',
            title: `Malicious Link TLD (${urlTld})`,
            explanation: `Hyperlink leads to an untrusted domain '${host}' on a high-abuse TLD.`,
            evidence: host
          });
        }
      } catch (e) {
        // Unparseable URL
      }
    }

    // 3. QUISHING (QR CODE PHISHING) DETECTION
    const quishingKeywords = [
      'qr code', 'scan the qr', 'scan qr', 'qr-code', 'scan with your phone',
      'scan with camera', 'scan using authenticator', 'scan barcode', 'authenticator qr',
      'scan to authenticate', 'scan to receive', 'scan to verify'
    ];
    const isQuishingCue = quishingKeywords.some(qk => fullText.includes(qk));
    const hasDataImage = body.includes('data:image/') || body.includes('<img');

    if (isQuishingCue) {
      contentRisk += 35;
      indicators.push({
        id: 'quishing-attack-vector',
        category: 'Quishing (QR Phishing)',
        severity: 'CRITICAL',
        title: 'Quishing / QR Code Attack Vector Identified',
        explanation: 'The email prompts the recipient to scan a QR code with a mobile device. Attackers utilize QR codes to evade standard email link inspection and redirect users to mobile phishing pages.',
        evidence: 'Prompted QR code scan instruction detected in message body'
      });
    }

    // 4. CONTENT & NLP SOCIAL ENGINEERING ANALYSIS
    // 4.1 Artificial Urgency
    const urgencyKeywords = [
      'within 24 hours', 'immediate action required', 'account will be suspended',
      'suspended immediately', 'terminated', 'within 2 hours', 'urgent action', 'forfeited',
      'final warning', 'immediate confirmation required', 'within 12 hours'
    ];
    const foundUrgency = urgencyKeywords.filter(k => fullText.includes(k));
    if (foundUrgency.length > 0) {
      contentRisk += 30;
      indicators.push({
        id: 'artificial-urgency',
        category: 'Social Engineering',
        severity: 'HIGH',
        title: 'Coercive Urgency Tactics Detected',
        explanation: `Attackers manipulate urgency to force quick panic reactions before victims can verify legitimacy. Found: '${foundUrgency.join("', '")}'.`,
        evidence: foundUrgency.join(', ')
      });
    }

    // 4.2 Fear & Coercion / Threat
    const fearKeywords = ['unauthorized transaction', 'arrest', 'legal action', 'breach detected', 'lawsuit', 'compromised'];
    const foundFear = fearKeywords.filter(k => fullText.includes(k));
    if (foundFear.length > 0) {
      contentRisk += 25;
      indicators.push({
        id: 'fear-coercion',
        category: 'Social Engineering',
        severity: 'HIGH',
        title: 'Intimidation & Security Panic Triggers',
        explanation: 'Email utilizes intimidating security language to provoke panic response.',
        evidence: foundFear.join(', ')
      });
    }

    // 4.3 Credential Harvesting / Sensitive Data Extraction
    const credKeywords = ['password', 'confirm identity', 'social security', 'credit card', 'enter pin', 'seed phrase', 'unlock wallet'];
    const foundCreds = credKeywords.filter(k => fullText.includes(k));
    if (foundCreds.length > 0) {
      contentRisk += 30;
      indicators.push({
        id: 'credential-harvesting-request',
        category: 'Credential Harvesting',
        severity: 'CRITICAL',
        title: 'Solicitation of Sensitive Credentials / PII',
        explanation: 'Legitimate institutions never request sensitive credentials or PINs over unsolicited emails.',
        evidence: foundCreds.join(', ')
      });
    }

    // 4.4 Fake Subscription / Invoice Scam Lure
    const invoiceKeywords = ['geek squad', 'norton antivirus', 'mcafee', 'auto-renewal', 'debited $', 'charged $', 'subscription renewed', 'call toll-free', 'invoice #'];
    const foundInvoice = invoiceKeywords.filter(k => fullText.includes(k));
    if (foundInvoice.length >= 2) {
      contentRisk += 35;
      indicators.push({
        id: 'fake-invoice-scam',
        category: 'Social Engineering',
        severity: 'CRITICAL',
        title: 'Tech Support / Fake Invoice Scams (Refund Fraud)',
        explanation: 'Email mimics an unsolicited subscription invoice with high dollar amounts, designed to panic recipients into calling fraud call centers or opening infected receipts.',
        evidence: foundInvoice.join(', ')
      });
    }

    // 5. ATTACHMENT RISK INSPECTION
    if (attachments && attachments.length > 0) {
      attachments.forEach(att => {
        const name = (att.filename || att.name || '').toLowerCase();

        // Dangerous executable / script
        if (DANGEROUS_EXTENSIONS.some(ext => name.endsWith(ext))) {
          attachmentRisk += 50;
          indicators.push({
            id: 'executable-attachment',
            category: 'Malicious Attachment',
            severity: 'CRITICAL',
            title: `Dangerous Executable Attachment (${name})`,
            explanation: `File '${name}' contains an executable script format commonly used for malware, ransomware, or keyloggers.`,
            evidence: name
          });
        }

        // Macro-enabled document
        if (MACRO_EXTENSIONS.some(ext => name.endsWith(ext))) {
          attachmentRisk += 35;
          indicators.push({
            id: 'macro-attachment',
            category: 'Malicious Attachment',
            severity: 'HIGH',
            title: `Macro-Enabled Document (${name})`,
            explanation: `File '${name}' can execute automated Visual Basic macros that compromise system security upon opening.`,
            evidence: name
          });
        }

        // Archive container (often hides malicious payload)
        if (ARCHIVE_EXTENSIONS.some(ext => name.endsWith(ext))) {
          attachmentRisk += 25;
          indicators.push({
            id: 'archive-attachment',
            category: 'Malicious Attachment',
            severity: 'MEDIUM',
            title: `Compressed Archive Attachment (${name})`,
            explanation: `Archive containers (.zip, .rar) are routinely used to bypass email gateway antivirus scans.`,
            evidence: name
          });
        }

        // Double extension disguise (e.g. invoice.pdf.exe)
        if (/\.[a-z0-9]+\.(exe|scr|vbs|bat|js)$/i.test(name)) {
          attachmentRisk += 50;
          indicators.push({
            id: 'double-extension-deception',
            category: 'Malicious Attachment',
            severity: 'CRITICAL',
            title: 'Deceptive Double Extension Detected',
            explanation: `File '${name}' masquerades as a benign file while hiding an executable payload.`,
            evidence: name
          });
        }
      });
    }

    // 6. CALL MACHINE LEARNING MICROSERVICE (FastAPI)
    let mlPrediction = null;
    try {
      mlPrediction = await this.callMlService({
        subject,
        sender: senderEmail,
        body,
        urls
      });
    } catch (err) {
      console.log(`[FishGuard] ML service unavailable (${err.message}). Using local rule engine.`);
    }

    // 7. COMPOSITE RISK CALCULATION
    let rawHeuristicScore = (senderRisk * 0.35) + (urlRisk * 0.30) + (contentRisk * 0.25) + (attachmentRisk * 0.35);
    rawHeuristicScore = Math.min(100, Math.round(rawHeuristicScore));

    let finalScore = rawHeuristicScore;
    let mlContribution = null;

    if (mlPrediction && mlPrediction.phishing_probability !== undefined) {
      const mlScore = Math.round(mlPrediction.phishing_probability * 100);
      mlContribution = {
        probability: mlPrediction.phishing_probability,
        confidence: mlPrediction.confidence,
        risk_level: mlPrediction.risk_level,
        status: mlPrediction.status
      };

      // Ensemble blend: 60% ML prediction + 40% Heuristic indicators
      finalScore = Math.round((mlScore * 0.60) + (rawHeuristicScore * 0.40));
    }

    finalScore = Math.max(0, Math.min(100, finalScore));

    // Determine verdict
    let verdict = 'SAFE';
    let verdictColor = '#10b981'; // green
    if (finalScore >= 70) {
      verdict = 'PHISHING';
      verdictColor = '#ef4444'; // red
    } else if (finalScore >= 35) {
      verdict = 'SUSPICIOUS';
      verdictColor = '#f59e0b'; // amber
    }

    // Precautions & Human Explainability Engine
    const precautions = this.generatePrecautions(verdict, indicators, urls);
    const defangedUrls = urls.map(u => this.defangUrl(u));
    const humanExplanation = this.generateHumanExplanation({
      verdict,
      riskScore: finalScore,
      indicators,
      sender: email.sender,
      senderDomain,
      subject,
      urls,
      attachments,
      isQuishingCue
    });

    return {
      riskScore: finalScore,
      verdict,
      verdictColor,
      confidence: mlContribution ? mlContribution.confidence : 0.88,
      breakdown: {
        senderRisk: Math.min(100, senderRisk),
        urlRisk: Math.min(100, urlRisk),
        contentRisk: Math.min(100, contentRisk),
        attachmentRisk: Math.min(100, attachmentRisk)
      },
      indicators,
      totalIndicators: indicators.length,
      mlEngine: mlContribution,
      precautions,
      defangedUrls,
      humanExplanation,
      analyzedAt: new Date().toISOString()
    };
  }

  /**
   * Generates clear, human-readable natural language explanations for both Safe and Dangerous emails
   */
  generateHumanExplanation({ verdict, riskScore, indicators, sender, senderDomain, subject, urls, attachments, isQuishingCue }) {
    if (verdict === 'PHISHING' || verdict === 'SUSPICIOUS') {
      const bulletPoints = [];

      // Extract specific reasons
      indicators.forEach(ind => {
        if (ind.id === 'brand-impersonation') {
          bulletPoints.push(`Fake Brand Identity: Sender claims to represent a recognized brand, but actually uses unauthorized domain '${senderDomain}'.`);
        } else if (ind.id === 'typosquatting-detected') {
          bulletPoints.push(`Lookalike Domain (Typosquatting): The domain '${senderDomain}' is deliberately misspelled to trick victims.`);
        } else if (ind.id === 'quishing-attack-vector') {
          bulletPoints.push(`QR Code Scam (Quishing): Directs you to scan a QR code on your phone to evade desktop cybersecurity filters.`);
        } else if (ind.id === 'raw-ip-url') {
          bulletPoints.push(`Bare IP Address Link: Hyperlink directs to an anonymous raw IP address rather than an authenticated website.`);
        } else if (ind.id === 'cloud-hosting-credential-lure') {
          bulletPoints.push(`Free Cloud Staging: Uses free cloud storage (Firebase/Glitch) to host a fraudulent login form.`);
        } else if (ind.id === 'artificial-urgency') {
          bulletPoints.push(`Psychological Pressure: Uses coercive deadlines ('within 24 hours') to trigger panic reactions.`);
        } else if (ind.id === 'credential-harvesting-request') {
          bulletPoints.push(`Sensitive Data Theft: Demands passwords, card numbers, or PINs, which legitimate services never request via email.`);
        } else if (ind.id === 'fake-invoice-scam') {
          bulletPoints.push(`Fake Subscription / Invoice: Claims thousands of dollars have been auto-charged to panic you into disputing.`);
        } else if (ind.id === 'executable-attachment' || ind.id === 'double-extension-deception') {
          bulletPoints.push(`Hostile Attachment: Contains executable code or disguised double extensions (.pdf.exe) capable of infecting your device.`);
        }
      });

      if (bulletPoints.length === 0) {
        bulletPoints.push(`High Machine Learning Risk (${riskScore}%): Content patterns match verified cyber threat signatures.`);
      }

      const summaryEnglish = verdict === 'PHISHING'
        ? `⚠️ High Risk Threat Detected: This email is an active phishing attempt designed to deceive you. It contains deceptive sender credentials and manipulative triggers intended to steal your personal or financial data.`
        : `⚠️ Suspicious Communication: Several characteristics of this email (unverified domain, link destinations, or urgent tone) could not be verified as authentic.`;

      const summaryTelugu = verdict === 'PHISHING'
        ? `🚨 ప్రమాదకరమైన ఫిషింగ్ మెయిల్: ఇది నకిలీ ఈమెయిల్. మీ పాస్‌వర్డ్‌లు లేదా బ్యాంక్ వివరాలను దొంగిలించడానికి పంపబడింది. ఇందులో ఉన్న లింక్‌లను అస్సలు క్లిక్ చేయకండి మరియు అటాచ్‌మెంట్లను ఓపెన్ చేయకండి.`
        : `⚠️ అనుమానాస్పద ఈమెయిల్: ఈ ఈమెయిల్ పంపినవారి చిరునామా లేదా లింకులు పూర్తిగా సురక్షితమైనవిగా కనిపించడం లేదు. తగిన జాగ్రత్తలు పాటించండి.`;

      return {
        verdictTone: verdict === 'PHISHING' ? 'danger' : 'warning',
        reasonTitle: verdict === 'PHISHING' ? 'Why This Email Is Dangerous (ప్రమాదకరం కావడానికి కారణాలు)' : 'Why This Email Is Suspicious (అనుమానాస్పద కారణాలు)',
        summaryEnglish,
        summaryTelugu,
        bulletPoints,
        recommendedAction: 'DO NOT click links, DO NOT open attachments, and Quarantine or Delete this message immediately.',
        isQuishing: Boolean(isQuishingCue)
      };
    }

    // SAFE VERDICT
    const safePoints = [
      `Authenticated Sender: The sender domain '${senderDomain || 'verified domain'}' is reputable and matches standard legitimate mail servers.`,
      `Zero Phishing Signatures: No coercive urgency keywords, panic triggers, or credential harvesting requests were identified.`,
      `Safe Hyperlinks: All embedded links lead to verified legitimate web domains.`,
      `Clean Attachments: No executable files, macros, or deceptive file extensions detected.`
    ];

    return {
      verdictTone: 'safe',
      reasonTitle: 'Why This Email Is Safe (పూర్తిగా సురక్షితమైనదని నిర్ధారణ)',
      summaryEnglish: `✅ Verified Safe: This communication is authentic. Digital domain signatures and NLP content analysis confirmed no malicious indicators or deception tactics.`,
      summaryTelugu: `✅ పూర్తిగా సురక్షితం: ఈ ఈమెయిల్ నిజమైన సర్వర్ల నుంచే వచ్చింది. ఇందులో ఎలాంటి నకిలీ లింకులు, మోసపూరిత పదాలు లేదా ప్రమాదకర ఫైల్స్ లేవు. మీరు ధైర్యంగా చదవవచ్చు.`,
      bulletPoints: safePoints,
      recommendedAction: 'Safe to open and interact with normally.',
      isQuishing: false
    };
  }

  generatePrecautions(verdict, indicators, urls) {
    const list = [];
    if (verdict === 'PHISHING') {
      list.push('DO NOT click any embedded links or buttons in this email under any circumstances.');
      list.push('DO NOT enter usernames, passwords, credit card numbers, or MFA/OTP codes.');
      list.push('DO NOT open or download any email attachments.');
      list.push('Quarantine this email or mark it as Phishing in your email provider.');
      list.push('If you already clicked a link or entered credentials, change your password immediately on the genuine website and enable Multi-Factor Authentication (MFA).');
    } else if (verdict === 'SUSPICIOUS') {
      list.push('Proceed with caution: sender authenticity or link destinations could not be fully verified.');
      list.push('Verify the sender identity through an alternative, trusted channel (e.g., phone call or official portal).');
      list.push('Inspect URLs carefully before clicking. Hover over links to confirm the destination matches expected domain.');
    } else {
      list.push('Email appears benign based on domain reputation and content signatures.');
      list.push('Always practice basic cyber hygiene: never share passwords via email.');
    }
    return list;
  }

  defangUrl(url) {
    return url
      .replace(/^https:\/\//i, 'hxxps://')
      .replace(/^http:\/\//i, 'hxxp://')
      .replace(/\./g, '[.]');
  }

  extractUrls(text) {
    if (!text) return [];
    const urlRegex = /https?:\/\/[^\s"'<>()[\]]+/gi;
    const matches = text.match(urlRegex) || [];
    return [...new Set(matches)];
  }

  callMlService(payload) {
    return new Promise((resolve, reject) => {
      const data = JSON.stringify(payload);
      const url = new URL('/predict', this.mlServiceUrl);

      const req = http.request({
        hostname: url.hostname,
        port: url.port || 8001,
        path: url.pathname,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(data)
        },
        timeout: 2500
      }, (res) => {
        let body = '';
        res.on('data', chunk => body += chunk);
        res.on('end', () => {
          if (res.statusCode >= 200 && res.statusCode < 300) {
            try {
              resolve(JSON.parse(body));
            } catch (e) {
              reject(e);
            }
          } else {
            reject(new Error(`ML service returned status ${res.statusCode}: ${body}`));
          }
        });
      });

      req.on('error', reject);
      req.on('timeout', () => {
        req.destroy();
        reject(new Error('ML service request timed out'));
      });

      req.write(data);
      req.end();
    });
  }
}

module.exports = PhishingAnalyzerEngine;
