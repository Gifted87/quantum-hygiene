import { ChangeEvent, FormEvent, useEffect, useState } from 'react';
import {
  BtcFeeRates,
  EvmFeeDataGwei,
  PUBLIC_BTC_PRESET_ADDRESSES,
  PqcAttestation,
  ScanReport,
  fetchLiveBtcFeeRates,
  fetchLiveEvmFeeData,
  parseHardwareWalletExportJson,
  verifyPqcAttestation,
} from '@quantum-hygiene/core';
import { API_BASE, client, getAuthToken, setAuthToken } from './client';
import { OneClickSweep } from './OneClickSweep';
import { ApiDocsSection } from './ApiDocsSection';

type Page = 'home' | 'notify' | 'treasury' | 'sweep' | 'api' | 'about';

function ConfettiBurst() {
  const colors = ['#34D399', '#38BDF8', '#FACC15', '#F472B6', '#A78BFA'];
  return (
    <div aria-hidden="true" className="pointer-events-none relative mx-auto h-0 max-w-xl overflow-visible">
      {Array.from({ length: 18 }).map((_, i) => (
        <span
          key={i}
          className="confetti-piece absolute inline-block h-2.5 w-2.5 rounded-sm"
          style={{
            left: `${5 + i * 5.2}%`,
            top: '-8px',
            backgroundColor: colors[i % colors.length],
            animationDelay: `${(i % 5) * 0.08}s`,
          }}
        />
      ))}
    </div>
  );
}

export default function App() {
  const [page, setPage] = useState<Page>('home');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Primary HIBP Search State
  const [query, setQuery] = useState('');
  const [checking, setChecking] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [auditId, setAuditId] = useState<string | null>(null);
  const [attestation, setAttestation] = useState<PqcAttestation | null>(null);
  const [showConfetti, setShowConfetti] = useState(false);

  // Live Telemetry & SQLite Data
  const [btcFees, setBtcFees] = useState<BtcFeeRates | null>(null);
  const [evmFees, setEvmFees] = useState<EvmFeeDataGwei | null>(null);
  const [stats, setStats] = useState({
    totalAuditsRun: 0,
    totalAddressesChecked: 0,
    totalExposedAddressesFound: 0,
    totalMigrationsDrafted: 0,
    activeAlertSubscriptions: 0,
  });
  const [wallets, setWallets] = useState<Array<Record<string, unknown>>>([]);
  const [audits, setAudits] = useState<Array<Record<string, unknown>>>([]);
  const [apiKeys, setApiKeys] = useState<Array<Record<string, unknown>>>([]);

  // Sub-page form states
  const [notifyEmail, setNotifyEmail] = useState('');
  const [notifyAddr, setNotifyAddr] = useState('');
  const [notifyChain, setNotifyChain] = useState<'btc' | 'evm'>('btc');
  const [notifyRule, setNotifyRule] = useState<'address_reuse' | 'low_fee_window'>('address_reuse');
  const [notifyThreshold, setNotifyThreshold] = useState('8');
  const [flashMessage, setFlashMessage] = useState<string | null>(null);
  const [devConfirmUrl, setDevConfirmUrl] = useState<string | null>(null);
  const [subscribing, setSubscribing] = useState(false);

  const [treasuryLabel, setTreasuryLabel] = useState('');
  const [treasuryInput, setTreasuryInput] = useState('');

  const [keyLabel, setKeyLabel] = useState('');
  const [newRawKey, setNewRawKey] = useState<string | null>(null);
  const [offlineCertInput, setOfflineCertInput] = useState('');
  const [offlineCertValid, setOfflineCertValid] = useState<boolean | null>(null);

  const [loginEmail, setLoginEmail] = useState('');
  const [loginToken, setLoginToken] = useState('');
  const [loggedIn, setLoggedIn] = useState<boolean>(Boolean(getAuthToken()));
  const [authBusy, setAuthBusy] = useState<'send' | 'verify' | null>(null);
  const [authFeedback, setAuthFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [inlineNotifyFeedback, setInlineNotifyFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  async function refreshBackend() {
    client
      .getGlobalStats()
      .then(setStats)
      .catch(() => {});
    try {
      const [w, a, k] = await Promise.all([
        client.listWallets(),
        client.listAudits(),
        client.listApiKeys(),
      ]);
      setWallets(w.wallets);
      setAudits(a.audits);
      setApiKeys(k.keys);
    } catch {
      // Ignore transient startup delay
    }
  }

  useEffect(() => {
    refreshBackend();
    fetchLiveBtcFeeRates('mainnet').then(setBtcFees).catch(() => {});
    fetchLiveEvmFeeData('ethereum').then(setEvmFees).catch(() => {});

    // Handle links coming back from alert emails (?notify=... and ?q=...)
    const params = new URLSearchParams(window.location.search);
    const notifyStatus = params.get('notify');
    const q = params.get('q');
    if (notifyStatus === 'confirmed') {
      setFlashMessage("Subscription confirmed. We'll email you only when something changes on-chain.");
    } else if (notifyStatus === 'unsubscribed') {
      setFlashMessage('You have been unsubscribed and your watch-only address was removed.');
    } else if (notifyStatus === 'invalid') {
      setSearchError('That link is invalid or has expired. Please subscribe again.');
    }
    if (q) {
      setQuery(q);
      executeCheck(q);
    }
    if (notifyStatus || q) {
      window.history.replaceState(null, '', window.location.pathname);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function executeCheck(overrideQuery?: string) {
    const target = (overrideQuery ?? query).trim();
    if (!target) {
      setSearchError('Enter a Bitcoin address, xpub/zpub, 0x Ethereum address, or ENS name.');
      return;
    }
    setSearchError(null);
    setFlashMessage(null);
    setChecking(true);
    setShowConfetti(false);
    setReport(null);
    setAuditId(null);
    setAttestation(null);

    try {
      const res = await client.checkExposure(target);
      setReport(res.report);
      setAuditId(res.auditId);
      setAttestation(res.attestation);
      if (res.report.exposedAddresses === 0) {
        setShowConfetti(true);
      }
      await refreshBackend();
    } catch (err) {
      setSearchError((err as Error).message);
    } finally {
      setChecking(false);
    }
  }

  function handleSearchSubmit(e: FormEvent) {
    e.preventDefault();
    executeCheck();
  }

  async function handleConnectBrowserWallet() {
    setSearchError(null);
    if (!window.ethereum) {
      setSearchError('No injected Ethereum wallet (MetaMask / Rabby) detected in this browser.');
      return;
    }
    try {
      const accounts = (await window.ethereum.request({ method: 'eth_requestAccounts' })) as string[];
      if (accounts?.[0]) {
        setQuery(accounts[0]);
        setPage('home');
        executeCheck(accounts[0]);
      }
    } catch (err) {
      setSearchError((err as Error).message || 'Wallet connection cancelled.');
    }
  }

  async function handleSubscribeSubmit(e: FormEvent) {
    e.preventDefault();
    setSearchError(null);
    setFlashMessage(null);
    setDevConfirmUrl(null);
    setInlineNotifyFeedback(null);
    setSubscribing(true);
    try {
      const targetAddress =
        page === 'notify'
          ? notifyAddr.trim() || undefined
          : report?.addresses?.[0]?.address || query.trim() || undefined;
      const targetChain =
        page === 'notify'
          ? notifyChain
          : (report?.chain as 'btc' | 'evm' | undefined) || notifyChain;
      const res = await client.subscribeEmail({
        email: notifyEmail,
        chain: targetChain,
        address: targetAddress,
        ruleType: page === 'notify' ? notifyRule : 'address_reuse',
        thresholdValue:
          page === 'notify' && notifyRule === 'low_fee_window'
            ? Number(notifyThreshold)
            : undefined,
      });
      const okMsg = `Almost done: we sent a confirmation link to ${notifyEmail}. Alerts start once you click it (valid 72 hours).`;
      setFlashMessage(okMsg);
      setInlineNotifyFeedback({ kind: 'ok', text: okMsg });
      setDevConfirmUrl(res.devConfirmUrl ?? null);
      setNotifyEmail('');
      setNotifyAddr('');
      refreshBackend();
    } catch (err) {
      const msg = (err as Error).message;
      setSearchError(msg);
      setInlineNotifyFeedback({ kind: 'err', text: msg });
    } finally {
      setSubscribing(false);
    }
  }

  async function handleHardwareFile(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const parsed = parseHardwareWalletExportJson(await file.text());
      setTreasuryLabel(parsed.label);
      setTreasuryInput(parsed.xpub);
      setFlashMessage(`Loaded watch-only ${parsed.sourceWallet} export (${parsed.label}).`);
    } catch (err) {
      setSearchError((err as Error).message);
    }
  }

  async function handleSaveTreasuryWallet(e: FormEvent) {
    e.preventDefault();
    if (!treasuryInput.trim()) return;
    setSearchError(null);
    try {
      const res = await client.addEncryptedWallet(
        treasuryLabel.trim() || 'Watch-Only Treasury',
        treasuryInput.trim()
      );
      setTreasuryLabel('');
      setTreasuryInput('');
      setFlashMessage(
        res.usedPqcEnvelope
          ? 'Saved to SQLite using Hybrid X25519 + NIST FIPS 203 ML-KEM-768 encrypted transport.'
          : 'Saved to SQLite.'
      );
      refreshBackend();
    } catch (err) {
      setSearchError((err as Error).message);
    }
  }

  const navLinks: Array<{ id: Page; label: string }> = [
    { id: 'home', label: 'Home' },
    { id: 'notify', label: 'Notify Me' },
    { id: 'treasury', label: 'xpub & Treasury' },
    { id: 'sweep', label: 'Sweep Tool' },
    { id: 'api', label: 'API' },
    { id: 'about', label: 'Who, What & Why' },
  ];

  return (
    <div className="min-h-screen flex flex-col bg-[#111A26] text-slate-100 overflow-x-hidden">
      {/* Top HIBP Global Navigation Bar */}
      <header className="border-b border-slate-800/90 bg-[#0D1520] sticky top-0 z-30">
        <div className="mx-auto flex max-w-5xl items-center justify-between gap-4 px-4 sm:px-5 py-3.5">
          <button
            type="button"
            onClick={() => {
              setPage('home');
              setMobileMenuOpen(false);
            }}
            className="flex items-center gap-2.5 text-left hover:opacity-90 shrink-0"
          >
            <img src="/favicon.svg" alt="Quantum Hygiene logo" className="h-7 w-7 rounded-md" />
            <span className="text-base font-extrabold tracking-tight text-white">
              quantum hygiene
            </span>
          </button>

          {/* Desktop Navigation */}
          <nav className="hidden md:flex items-center gap-5 text-sm font-medium">
            {navLinks.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setPage(item.id);
                  setSearchError(null);
                  setFlashMessage(null);
                }}
                className={`px-2 py-1 transition-colors ${
                  page === item.id
                    ? 'text-[#38BDF8] font-semibold'
                    : 'text-slate-300 hover:text-white'
                }`}
              >
                {item.label}
              </button>
            ))}
          </nav>

          {/* Mobile Hamburger Button */}
          <button
            type="button"
            aria-label="Toggle navigation menu"
            aria-expanded={mobileMenuOpen}
            onClick={() => setMobileMenuOpen((v) => !v)}
            className="md:hidden inline-flex h-10 w-10 items-center justify-center rounded-md border border-slate-700/80 bg-[#132032] text-slate-200 hover:text-white"
          >
            {mobileMenuOpen ? (
              <svg className="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
                <path strokeLinecap="round" d="M6 6l12 12M18 6L6 18" />
              </svg>
            ) : (
              <svg className="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
                <path strokeLinecap="round" d="M4 7h16M4 12h16M4 17h16" />
              </svg>
            )}
          </button>
        </div>

        {/* Mobile Dropdown Navigation Drawer */}
        {mobileMenuOpen && (
          <nav className="md:hidden border-t border-slate-800 bg-[#0D1520] px-4 py-3 flex flex-col gap-1">
            {navLinks.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setPage(item.id);
                  setMobileMenuOpen(false);
                  setSearchError(null);
                  setFlashMessage(null);
                }}
                className={`w-full text-left rounded-md px-3 py-2.5 text-sm font-semibold transition-colors ${
                  page === item.id
                    ? 'bg-[#14253B] text-[#38BDF8]'
                    : 'text-slate-300 hover:bg-slate-800/60 hover:text-white'
                }`}
              >
                {item.label}
              </button>
            ))}
          </nav>
        )}
      </header>

      {/* Flash & Error Notifications */}
      {flashMessage && (
        <div className="bg-emerald-900/80 border-b border-emerald-500/40 px-5 py-3 text-center text-sm text-emerald-100">
          {flashMessage}
          {devConfirmUrl && (
            <div className="mt-1 text-xs text-emerald-200/90">
              Dev mode (no RESEND_API_KEY set), so the email was printed to the server log.{' '}
              <a href={devConfirmUrl} className="font-semibold underline">
                Open the confirmation link
              </a>
            </div>
          )}
        </div>
      )}
      {page !== 'home' && searchError && (
        <div className="bg-red-950/80 border-b border-red-500/40 px-5 py-3 text-center text-sm text-red-200">
          {searchError}
        </div>
      )}

      {/* ==================== PAGE 1: HOME (HIBP SEARCH + VERDICT BAND + INCIDENTS) ==================== */}
      {page === 'home' && (
        <main className="flex-1">
          {/* Iconic Centered HIBP Hero Stage */}
          <section className="hibp-stage px-4 sm:px-5 pt-10 pb-12 sm:pt-14 sm:pb-16 text-center">
            <div className="mx-auto max-w-3xl">
              <h1 className="text-3xl sm:text-5xl md:text-6xl font-extrabold tracking-tight text-white">
                quantum hygiene
              </h1>
              <p className="mt-3 sm:mt-4 text-sm sm:text-lg text-slate-300 font-normal px-1">
                Check if your Bitcoin or Ethereum address has an exposed public key on-chain
              </p>

              {/* Giant Fused Input + "exposed?" Button (stacks cleanly on mobile) */}
              <form
                onSubmit={handleSearchSubmit}
                className="mx-auto mt-6 sm:mt-8 flex flex-col sm:flex-row max-w-2xl overflow-hidden rounded-md shadow-2xl ring-1 ring-white/15"
              >
                <input
                  type="text"
                  aria-label="Bitcoin address, xpub, Ethereum address, or ENS name"
                  placeholder="BTC address, xpub, 0x address, or vitalik.eth"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  className="h-13 sm:h-16 min-w-0 flex-1 bg-white px-4 sm:px-5 py-3.5 text-sm sm:text-lg text-slate-900 placeholder:text-slate-400 tabular-mono focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={checking}
                  className="h-12 sm:h-16 bg-[#2B8CBE] hover:bg-[#2377A3] disabled:opacity-60 px-6 sm:px-9 text-base sm:text-xl font-bold text-white transition-colors whitespace-nowrap"
                >
                  {checking ? 'checking...' : 'exposed?'}
                </button>
              </form>

              {/* Subtle Quick-Test Links underneath Search Bar */}
              <div className="mt-4 flex flex-wrap items-center justify-center gap-x-4 gap-y-1.5 text-xs sm:text-sm text-slate-400">
                <span>Try a live check:</span>
                <button
                  type="button"
                  onClick={() => {
                    const addr = PUBLIC_BTC_PRESET_ADDRESSES[1];
                    setQuery(addr);
                    executeCheck(addr);
                  }}
                  className="text-[#38BDF8] hover:underline"
                >
                  Exposed BTC (4.00 BTC)
                </button>
                <span>·</span>
                <button
                  type="button"
                  onClick={() => {
                    const safeContract = '0x00000000219ab540356cBB839Cbe05303d7705Fa';
                    setQuery(safeContract);
                    executeCheck(safeContract);
                  }}
                  className="text-[#38BDF8] hover:underline"
                >
                  Safe Contract (Eth2 Deposit)
                </button>
                <span>·</span>
                <button
                  type="button"
                  onClick={() => {
                    setQuery('vitalik.eth');
                    executeCheck('vitalik.eth');
                  }}
                  className="text-[#38BDF8] hover:underline"
                >
                  vitalik.eth
                </button>
                <span>·</span>
                <button
                  type="button"
                  onClick={handleConnectBrowserWallet}
                  className="text-[#38BDF8] hover:underline"
                >
                  Connect Browser Wallet
                </button>
              </div>

              {searchError && (
                <div className="mx-auto mt-5 max-w-xl rounded bg-red-950/80 border border-red-500/40 px-4 py-3 text-sm text-red-200">
                  {searchError}
                </div>
              )}
            </div>
          </section>

          {/* FULL-BLEED EDGE-TO-EDGE HIBP VERDICT BAND */}
          {report && (
            <>
              {report.exposedAddresses > 0 ? (
                <section className="hibp-verdict-exposed w-full border-y border-red-400/30 px-5 py-10 text-center">
                  <div className="mx-auto max-w-4xl">
                    <h2 className="text-3xl sm:text-4xl font-extrabold text-white">
                      Oh no — exposed!
                    </h2>
                    <p className="mx-auto mt-3 max-w-2xl text-base sm:text-lg text-red-100">
                      Public key exposed on-chain across{' '}
                      <strong>
                        {report.exposedAddresses} of {report.totalAddresses}
                      </strong>{' '}
                      scanned address(es) — putting{' '}
                      <strong className="underline">{report.exposedBalanceFormatted}</strong> (
                      {report.exposedPercentage}%) at risk of quantum key recovery. Hygiene Grade:{' '}
                      <strong>
                        {report.hygieneGrade} ({report.quantumExposureScore}/100)
                      </strong>
                      .
                    </p>

                    {/* Inline 1-Click Non-Custodial Sweep right inside the verdict */}
                    <OneClickSweep
                      report={report}
                      auditId={auditId}
                      btcFees={btcFees}
                      evmFees={evmFees}
                      onSaved={refreshBackend}
                      onRecheck={() => executeCheck()}
                    />
                  </div>
                </section>
              ) : (
                <section className="hibp-verdict-safe w-full border-y border-emerald-400/30 px-5 py-10 text-center overflow-hidden">
                  {showConfetti && <ConfettiBurst />}
                  <div className="mx-auto max-w-3xl">
                    <h2 className="text-3xl sm:text-4xl font-extrabold text-white">
                      Good news — no exposure found!
                    </h2>
                    <p className="mx-auto mt-3 max-w-2xl text-base sm:text-lg text-emerald-50">
                      No exposed public keys holding funds were found across{' '}
                      <strong>{report.totalAddresses}</strong> scanned address(es) (
                      {report.totalBalanceFormatted}). Only cryptographic hashes exist on-chain (
                      <strong>Grade {report.hygieneGrade} · 0/100 Exposure</strong>).
                    </p>

                    <form
                      onSubmit={handleSubscribeSubmit}
                      className="mx-auto mt-6 flex flex-col sm:flex-row max-w-lg overflow-hidden rounded-md shadow-lg"
                    >
                      <input
                        type="email"
                        required
                        placeholder="Email for exposure alerts"
                        value={notifyEmail}
                        onChange={(e) => setNotifyEmail(e.target.value)}
                        className="h-11 min-w-0 flex-1 bg-white px-4 text-sm text-slate-900 placeholder:text-slate-500 focus:outline-none"
                      />
                      <button
                        type="submit"
                        disabled={subscribing}
                        className="h-11 bg-[#0F172A] hover:bg-slate-900 disabled:opacity-60 px-5 text-sm font-bold text-white whitespace-nowrap"
                      >
                        {subscribing ? 'Sending...' : 'Notify me'}
                      </button>
                    </form>
                    {inlineNotifyFeedback && (
                      <div
                        className={`mx-auto mt-3 max-w-lg rounded px-4 py-2.5 text-xs font-medium ${
                          inlineNotifyFeedback.kind === 'ok'
                            ? 'bg-emerald-950/70 border border-emerald-300/40 text-emerald-100'
                            : 'bg-red-950/80 border border-red-400/50 text-red-100'
                        }`}
                      >
                        {inlineNotifyFeedback.text}
                      </div>
                    )}
                  </div>
                </section>
              )}

              {/* HIBP-Style Factual Address Exposure Breakdown List */}
              <section className="mx-auto max-w-4xl px-5 py-12">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-4">
                  <h3 className="text-xl font-bold text-white">
                    On-chain public key breakdown ({report.addresses.length})
                  </h3>
                  {attestation && auditId && (
                    <a
                      href={`${API_BASE}/v1/attestations/${auditId}`}
                      target="_blank"
                      rel="noreferrer"
                      className="text-xs tabular-mono text-[#38BDF8] hover:underline"
                    >
                      ✓ NIST FIPS 204 ML-DSA-65 Signed Certificate ({auditId})
                    </a>
                  )}
                </div>

                <div className="divide-y divide-slate-800/80">
                  {report.addresses.map((a) => (
                    <article key={a.address} className="py-7 flex flex-col sm:flex-row gap-5">
                      {/* Left Script Emblem (compact horizontal pill on mobile, 80px square on desktop) */}
                      <div
                        className={`rounded-lg border flex flex-row items-center justify-between px-3.5 py-2 sm:h-20 sm:w-24 sm:shrink-0 sm:flex-col sm:justify-center sm:px-2 ${
                          a.pubkeyExposed
                            ? 'border-red-500/40 bg-red-950/40 text-red-300'
                            : 'border-emerald-500/40 bg-emerald-950/30 text-emerald-300'
                        }`}
                      >
                        <span className="text-xs uppercase font-bold tracking-wider opacity-75">
                          {a.chain}
                        </span>
                        <span className="sm:mt-0.5 tabular-mono text-sm font-extrabold text-white">
                          {a.scriptOrAccountType.slice(0, 8)}
                        </span>
                      </div>

                      {/* Right Prose Explanation */}
                      <div className="flex-1 min-w-0 space-y-2">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <h4 className="tabular-mono text-base font-bold text-white break-all">
                            {a.address}
                          </h4>
                          <span
                            className={`rounded px-2.5 py-0.5 text-xs font-bold uppercase ${
                              a.pubkeyExposed
                                ? 'bg-red-500/20 text-red-300 border border-red-500/30'
                                : 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'
                            }`}
                          >
                            {a.pubkeyExposed ? `${a.riskLevel} exposure` : 'safe at rest'}
                          </span>
                        </div>

                        <p className="text-sm leading-relaxed text-slate-300">{a.explanation}</p>

                        <p className="text-xs text-slate-400">
                          <strong className="text-slate-200">On-chain facts:</strong> Balance{' '}
                          <span className="tabular-mono text-white">{a.balanceFormatted}</span> ·
                          Outgoing spends / nonce:{' '}
                          <span className="tabular-mono text-white">{a.outgoingTxCount}</span> ·
                          Public key state:{' '}
                          <span className="text-white">
                            {a.pubkeyExposed ? 'Broadcast in cleartext on-chain' : 'Protected behind hash'}
                          </span>
                          {a.erc20Balances && a.erc20Balances.length > 0 && (
                            <>
                              {' '}· ERC-20 tokens:{' '}
                              <span className="text-amber-300">
                                {a.erc20Balances.map((t) => t.balanceFormatted).join(', ')}
                              </span>
                            </>
                          )}
                        </p>

                        {a.safeOwners && a.safeOwners.length > 0 && (
                          <div className="pt-1">
                            <button
                              type="button"
                              onClick={() => {
                                const list = a.safeOwners!.join(', ');
                                setQuery(list);
                                executeCheck(list);
                              }}
                              className="text-xs font-semibold text-[#38BDF8] hover:underline"
                            >
                              Safe Multisig detected ({a.safeOwners.length} signer EOAs) — Click to audit all signer public keys →
                            </button>
                          </div>
                        )}
                      </div>
                    </article>
                  ))}
                </div>
              </section>
            </>
          )}

          {/* HIBP-Style Full-Width 4 Big Numbers Strip */}
          <section className="border-y border-slate-800 bg-[#0D1520] px-4 sm:px-5 py-8 sm:py-10">
            <div className="mx-auto grid max-w-5xl grid-cols-2 md:grid-cols-4 gap-5 sm:gap-8 text-center">
              <div>
                <div className="text-2xl sm:text-4xl font-extrabold text-white tabular-mono">
                  ~33%
                </div>
                <div className="mt-1 text-xs sm:text-sm text-slate-400">
                  of all BTC in exposed addresses
                </div>
              </div>
              <div>
                <div className="text-2xl sm:text-4xl font-extrabold text-white tabular-mono">
                  {stats.totalAddressesChecked.toLocaleString()}
                </div>
                <div className="mt-1 text-xs sm:text-sm text-slate-400">
                  addresses audited on this host
                </div>
              </div>
              <div>
                <div className="text-2xl sm:text-4xl font-extrabold text-[#38BDF8] tabular-mono">
                  {btcFees ? `${btcFees.halfHourFee} sat/vB` : 'Live'}
                </div>
                <div className="mt-1 text-xs sm:text-sm text-slate-400">
                  current Bitcoin sweep fee
                </div>
              </div>
              <div>
                <div className="text-2xl sm:text-4xl font-extrabold text-white tabular-mono">
                  FIPS 204
                </div>
                <div className="mt-1 text-xs sm:text-sm text-slate-400">
                  ML-DSA-65 signed certificates
                </div>
              </div>
            </div>
          </section>

          {/* Clean 3-Column Editorial "Why This Matters" */}
          <section className="mx-auto max-w-5xl px-5 py-14">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-8">
              <div className="space-y-2">
                <h3 className="text-lg font-bold text-white">Why exposed public keys matter</h3>
                <p className="text-sm leading-relaxed text-slate-400">
                  Quantum computers running Shor&apos;s algorithm attack exposed{' '}
                  <code className="text-slate-200">secp256k1</code> public keys—not SHA-256 or Keccak-256 hashes. Spending once from a Bitcoin address or sending one Ethereum transaction (<code className="text-slate-200">nonce &gt; 0</code>) permanently publishes your public key on-chain.
                </p>
              </div>
              <div className="space-y-2">
                <h3 className="text-lg font-bold text-white">How address rotation protects you</h3>
                <p className="text-sm leading-relaxed text-slate-400">
                  Fresh, unspent Bitcoin <code className="text-slate-200">P2WPKH</code> addresses and unused <code className="text-slate-200">nonce = 0</code> Ethereum accounts keep your public key hidden behind a cryptographic hash. Sweeping exposed funds into a fresh single-use address restores protection immediately.
                </p>
              </div>
              <div className="space-y-2">
                <h3 className="text-lg font-bold text-white">Zero private keys, ever</h3>
                <p className="text-sm leading-relaxed text-slate-400">
                  Quantum Hygiene never asks for seed phrases or private keys. Unsigned{' '}
                  <code className="text-slate-200">BIP174 PSBTs</code> and EVM sweeps are constructed 100% locally in your browser for offline signing on Coldcard, Ledger, Sparrow, or MetaMask.
                </p>
              </div>
            </div>
          </section>
        </main>
      )}

      {/* ==================== PAGE 2: NOTIFY ME (WATCHTOWER) ==================== */}
      {page === 'notify' && (
        <main className="mx-auto w-full max-w-2xl flex-1 px-5 py-14">
          <h1 className="text-3xl font-extrabold text-white">Notify Me</h1>
          <p className="mt-2 text-base text-slate-300">
            Get an email when an address you watch exposes its public key, when someone sends new funds to an
            address that is already exposed, or when network fees drop low enough to sweep cheaply.
          </p>

          <form onSubmit={handleSubscribeSubmit} className="mt-8 space-y-4 rounded-lg border border-slate-800 bg-[#142235] p-6">
            <div>
              <label className="block text-xs font-bold uppercase tracking-wider text-slate-400">
                What should we alert you about?
              </label>
              <select
                value={notifyRule}
                onChange={(e) => setNotifyRule(e.target.value as 'address_reuse' | 'low_fee_window')}
                className="mt-1.5 h-11 w-full rounded bg-[#0C1522] border border-slate-700 px-3 text-sm text-white"
              >
                <option value="address_reuse">Public-key exposure &amp; deposits to exposed addresses</option>
                <option value="low_fee_window">Low-fee sweep window</option>
              </select>
            </div>

            {notifyRule === 'address_reuse' ? (
              <div>
                <label className="block text-xs font-bold uppercase tracking-wider text-slate-400">
                  Address or xpub to watch
                </label>
                <input
                  type="text"
                  required
                  placeholder="bc1q... / zpub... / 0x... / name.eth"
                  value={notifyAddr}
                  onChange={(e) => setNotifyAddr(e.target.value)}
                  className="mt-1.5 h-11 w-full rounded bg-[#0C1522] border border-slate-700 px-3.5 text-sm tabular-mono text-white focus:outline-none"
                />
                <p className="mt-1 text-xs text-slate-500">
                  Watch-only. The chain is detected automatically. Never paste a seed phrase or private key.
                </p>
              </div>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-bold uppercase tracking-wider text-slate-400">Chain</label>
                  <select
                    value={notifyChain}
                    onChange={(e) => setNotifyChain(e.target.value as 'btc' | 'evm')}
                    className="mt-1.5 h-11 w-full rounded bg-[#0C1522] border border-slate-700 px-3 text-sm text-white"
                  >
                    <option value="btc">Bitcoin</option>
                    <option value="evm">Ethereum</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-bold uppercase tracking-wider text-slate-400">
                    Alert at or below ({notifyChain === 'btc' ? 'sat/vB' : 'Gwei'})
                  </label>
                  <input
                    type="number"
                    min="0.1"
                    step="0.1"
                    required
                    value={notifyThreshold}
                    onChange={(e) => setNotifyThreshold(e.target.value)}
                    className="mt-1.5 h-11 w-full rounded bg-[#0C1522] border border-slate-700 px-3 text-sm tabular-mono text-white"
                  />
                  <p className="mt-1 text-xs text-slate-500">
                    Now: {notifyChain === 'btc'
                      ? btcFees ? `${btcFees.halfHourFee} sat/vB` : '...'
                      : evmFees ? `${evmFees.maxFeePerGasGwei} Gwei` : '...'}
                  </p>
                </div>
              </div>
            )}

            <div>
              <label className="block text-xs font-bold uppercase tracking-wider text-slate-400">Email address</label>
              <input
                type="email"
                required
                placeholder="you@example.com"
                value={notifyEmail}
                onChange={(e) => setNotifyEmail(e.target.value)}
                className="mt-1.5 h-11 w-full rounded bg-white px-3.5 text-sm text-slate-900 focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={subscribing}
              className="w-full h-12 rounded bg-[#2B8CBE] hover:bg-[#2377A3] disabled:opacity-60 font-bold text-white"
            >
              {subscribing ? 'sending confirmation...' : 'notify me'}
            </button>
          </form>

          <section className="mt-10 space-y-4 text-sm leading-relaxed text-slate-300">
            <h2 className="text-lg font-bold text-white">How it works</h2>
            <ol className="list-decimal space-y-2 pl-5">
              <li>
                <strong className="text-white">Confirm your email.</strong> We send a one-time link. Nothing is watched
                until you click it, so nobody can sign up an inbox that isn't theirs.
              </li>
              <li>
                <strong className="text-white">We record a baseline.</strong> On confirmation we scan your address or
                xpub once and store its balance, deposit count, and whether its public key is exposed.
              </li>
              <li>
                <strong className="text-white">We re-check every 30 minutes.</strong> You get an email only when
                something changes: a public key gets exposed while funds remain, new funds land on an exposed address,
                or fees cross below your target (at most once per 24 hours).
              </li>
              <li>
                <strong className="text-white">One-click unsubscribe.</strong> Every email has an unsubscribe link that
                deletes the subscription and the watch-only address.
              </li>
            </ol>
          </section>
        </main>
      )}

      {/* ==================== PAGE 3: XPUB & TREASURY (DOMAIN SEARCH EQUIVALENT) ==================== */}
      {page === 'treasury' && (
        <main className="mx-auto w-full max-w-3xl flex-1 px-5 py-14">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h1 className="text-3xl font-extrabold text-white">xpub &amp; Treasury Monitor</h1>
              <p className="mt-1 text-sm text-slate-300">
                Audit entire HD wallets (<code className="text-white">xpub/ypub/zpub</code>), Output Descriptors, Coldcard/Sparrow exports, or Safe multisigs. Sealed in transit with{' '}
                <strong className="text-[#38BDF8]">Hybrid X25519 + NIST FIPS 203 ML-KEM-768</strong>.
              </p>
            </div>
            <label className="cursor-pointer rounded border border-slate-700 bg-[#142235] hover:bg-slate-800 px-4 py-2 text-xs font-semibold text-white">
              Import Coldcard / Sparrow JSON
              <input type="file" accept=".json" className="hidden" onChange={handleHardwareFile} />
            </label>
          </div>

          <form onSubmit={handleSaveTreasuryWallet} className="mt-6 space-y-3 rounded-lg border border-slate-800 bg-[#142235] p-5">
            <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
              <input
                type="text"
                placeholder="Vault Label (e.g. Coldcard Treasury)"
                value={treasuryLabel}
                onChange={(e) => setTreasuryLabel(e.target.value)}
                className="sm:col-span-4 h-11 rounded bg-[#0C1522] border border-slate-700 px-3.5 text-sm text-white"
              />
              <input
                type="text"
                required
                placeholder="zpub6r... / wpkh([xfp/84'/0'/0']xpub...) / 0xSafeAddress"
                value={treasuryInput}
                onChange={(e) => setTreasuryInput(e.target.value)}
                className="sm:col-span-8 h-11 rounded bg-[#0C1522] border border-slate-700 px-3.5 text-sm tabular-mono text-white"
              />
            </div>
            <button
              type="submit"
              className="h-11 rounded bg-[#2B8CBE] hover:bg-[#2377A3] px-6 text-sm font-bold text-white"
            >
              Seal with ML-KEM-768 &amp; Save to Watchlist
            </button>
          </form>

          <div className="mt-8 space-y-3">
            <h2 className="text-sm font-bold uppercase tracking-wider text-slate-400">
              Monitored Watch-Only Wallets ({wallets.length})
            </h2>
            {wallets.length === 0 ? (
              <p className="text-sm text-slate-500">No watch-only wallets saved yet.</p>
            ) : (
              wallets.map((w) => {
                const target =
                  (w.xpub_or_descriptor as string) ||
                  (w.addresses_json ? (JSON.parse(w.addresses_json as string) as string[]).join(', ') : '');
                return (
                  <div
                    key={w.id as string}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#142235] p-4"
                  >
                    <div className="min-w-0">
                      <div className="font-bold text-white">
                        {w.label as string}{' '}
                        <span className="ml-2 rounded bg-slate-800 px-2 py-0.5 text-xs font-normal uppercase text-slate-300">
                          {w.chain as string} · {w.network as string}
                        </span>
                      </div>
                      <div className="mt-1 truncate max-w-lg tabular-mono text-xs text-slate-400">
                        {target}
                      </div>
                    </div>
                    <div className="flex gap-2">
                      <button
                        type="button"
                        onClick={() => {
                          setQuery(target);
                          setPage('home');
                          executeCheck(target);
                        }}
                        className="rounded bg-[#2B8CBE] hover:bg-[#2377A3] px-3.5 py-1.5 text-xs font-bold text-white"
                      >
                        Check Now
                      </button>
                      <button
                        type="button"
                        onClick={async () => {
                          await client.removeWallet(w.id as string);
                          refreshBackend();
                        }}
                        className="rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                      >
                        Delete
                      </button>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </main>
      )}

      {/* ==================== PAGE 4: SWEEP TOOL ==================== */}
      {page === 'sweep' && (
        <main className="mx-auto w-full max-w-3xl flex-1 px-5 py-14">
          <h1 className="text-3xl font-extrabold text-white">Non-Custodial Address Sweep Tool</h1>
          <p className="mt-2 text-sm text-slate-300">
            Generate an unsigned <strong className="text-white">BIP174 PSBT</strong> (with{' '}
            <code>nonWitnessUtxo</code>, <code>bip32Derivation</code>, and BIP125 RBF) or{' '}
            <strong className="text-white">EVM Batch Sweep</strong> right in your browser.
          </p>

          {!report ? (
            <div className="mt-8 rounded-lg border border-slate-800 bg-[#142235] p-8 text-center">
              <p className="text-sm text-slate-300">
                Check an address or <code className="text-white">xpub</code> first so we can locate your exposed UTXOs or EOAs.
              </p>
              <button
                type="button"
                onClick={() => setPage('home')}
                className="mt-4 rounded bg-[#2B8CBE] px-6 py-2.5 text-sm font-bold text-white"
              >
                Check an Address First
              </button>
            </div>
          ) : report.exposedAddresses === 0 ? (
            <div className="mt-8 rounded-lg border border-emerald-500/30 bg-emerald-950/30 p-6 text-sm text-emerald-200">
              Your currently checked wallet ({report.totalBalanceFormatted}) has <strong>0 exposed public keys</strong>—no sweep is required!
            </div>
          ) : (
            <OneClickSweep
              report={report}
              auditId={auditId}
              btcFees={btcFees}
              evmFees={evmFees}
              onSaved={refreshBackend}
              onRecheck={() => executeCheck()}
            />
          )}
        </main>
      )}

      {/* ==================== PAGE 5: API & PQC ATTESTATIONS ==================== */}
      {page === 'api' && (
        <main className="mx-auto w-full max-w-4xl flex-1 px-5 py-14 space-y-10">
          <div>
            <h1 className="text-3xl font-extrabold text-white">Developer API &amp; ML-DSA-65 Attestations</h1>
            <p className="mt-2 text-sm text-slate-300">
              Query Quantum Hygiene programmatically from wallets, exchanges, and custody withdrawal pipelines—and verify{' '}
              <strong className="text-white">NIST FIPS 204 ML-DSA-65</strong> audit certificates offline.
            </p>
          </div>

          {/* API Key Generator */}
          <section className="rounded-lg border border-slate-800 bg-[#142235] p-6 space-y-4">
            <h2 className="text-lg font-bold text-white">API Keys</h2>
            <div className="flex flex-wrap gap-3">
              <input
                type="text"
                placeholder="Application name (e.g. Exchange Withdrawal Check)"
                value={keyLabel}
                onChange={(e) => setKeyLabel(e.target.value)}
                className="h-10 flex-1 min-w-[220px] rounded bg-[#0C1522] border border-slate-700 px-3.5 text-sm text-white"
              />
              <button
                type="button"
                onClick={async () => {
                  const created = await client.createApiKey(keyLabel.trim() || 'API Key');
                  setNewRawKey(created.rawKey);
                  setKeyLabel('');
                  refreshBackend();
                }}
                className="h-10 rounded bg-[#2B8CBE] hover:bg-[#2377A3] px-5 text-sm font-bold text-white"
              >
                Create API Key
              </button>
            </div>

            {newRawKey && (
              <div className="rounded border border-sky-500/40 bg-[#0B131E] p-4 space-y-2">
                <div className="text-xs font-bold text-[#38BDF8]">
                  Copy your key now (only its SHA3-256 hash is stored in SQLite):
                </div>
                <div className="tabular-mono text-sm text-white break-all">{newRawKey}</div>
                <pre className="overflow-x-auto rounded bg-slate-950 p-3 text-xs tabular-mono text-slate-300">
                  {`curl -H "x-api-key: ${newRawKey}" ${(API_BASE || (typeof window !== 'undefined' ? window.location.origin : 'https://quantum-hygiene.vercel.app'))}/v1/exposure/btc/bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh`}
                </pre>
              </div>
            )}

            {apiKeys.length > 0 && (
              <div className="divide-y divide-slate-800 text-xs">
                {apiKeys.map((k) => (
                  <div key={k.id as string} className="flex items-center justify-between py-2.5">
                    <span>
                      <strong className="text-white">{k.name as string}</strong> ·{' '}
                      <span className="tabular-mono text-slate-400">{k.key_prefix as string}...</span>
                    </span>
                    <div className="flex items-center gap-4">
                      <span className="tabular-mono text-slate-400">
                        {k.requests_this_month as number} reqs
                      </span>
                      {!k.revoked_at ? (
                        <button
                          type="button"
                          onClick={async () => {
                            await client.revokeApiKey(k.id as string);
                            refreshBackend();
                          }}
                          className="text-red-300 hover:underline"
                        >
                          Revoke
                        </button>
                      ) : (
                        <span className="text-red-400">Revoked</span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Interactive Full Developer API Reference */}
          <ApiDocsSection sampleKey={newRawKey} />

          {/* Offline ML-DSA-65 Verifier */}
          <section className="rounded-lg border border-slate-800 bg-[#142235] p-6 space-y-3">
            <h2 className="text-lg font-bold text-white">Offline ML-DSA-65 Certificate Verifier</h2>
            <p className="text-xs text-slate-400">
              Paste any JSON payload from <code>/v1/attestations/:auditId</code> to verify its SHA3-256 hash chain and NIST FIPS 204 signature in your browser.
            </p>
            <textarea
              rows={4}
              placeholder='{"report": {...}, "attestation": {"algorithm": "ML-DSA-65", ...}}'
              value={offlineCertInput}
              onChange={(e) => setOfflineCertInput(e.target.value)}
              className="w-full rounded bg-[#0C1522] border border-slate-700 p-3 text-xs tabular-mono text-white"
            />
            <div className="flex items-center gap-4">
              <button
                type="button"
                onClick={() => {
                  try {
                    const parsed = JSON.parse(offlineCertInput) as {
                      report: ScanReport;
                      attestation: PqcAttestation;
                    };
                    setOfflineCertValid(
                      verifyPqcAttestation(JSON.stringify(parsed.report), parsed.attestation)
                    );
                  } catch {
                    setOfflineCertValid(false);
                  }
                }}
                className="rounded bg-[#2B8CBE] px-5 py-2 text-xs font-bold text-white"
              >
                Verify Signature
              </button>
              {offlineCertValid === true && (
                <span className="text-xs font-bold text-emerald-400">
                  ✓ VALID NIST FIPS 204 ML-DSA-65 SIGNATURE
                </span>
              )}
              {offlineCertValid === false && (
                <span className="text-xs font-bold text-red-400">
                  ✖ INVALID OR TAMPERED PAYLOAD
                </span>
              )}
            </div>
          </section>

          {/* Recent Hash-Chained Audit Ledger */}
          {audits.length > 0 && (
            <section className="space-y-3">
              <h2 className="text-sm font-bold uppercase tracking-wider text-slate-400">
                Recent Hash-Chained Audits in SQLite ({audits.length})
              </h2>
              <div className="divide-y divide-slate-800 rounded-lg border border-slate-800 bg-[#142235] px-4 text-xs">
                {audits.slice(0, 10).map((a) => (
                  <div key={a.id as string} className="flex flex-wrap items-center justify-between gap-2 py-3">
                    <span className="tabular-mono text-white">{a.id as string}</span>
                    <span>
                      {(a.chain as string).toUpperCase()} · Grade{' '}
                      <strong>{a.hygieneGrade as string}</strong> ({a.exposureScore as number}/100)
                    </span>
                    <span className="tabular-mono text-slate-400">
                      SHA3: {(a.rowHash as string).slice(0, 16)}...
                    </span>
                    <a
                      href={`${API_BASE}/v1/attestations/${a.id as string}`}
                      target="_blank"
                      rel="noreferrer"
                      className="text-[#38BDF8] hover:underline"
                    >
                      View Certificate →
                    </a>
                  </div>
                ))}
              </div>
            </section>
          )}
        </main>
      )}

      {/* ==================== PAGE 6: WHO, WHAT & WHY (EDITORIAL + AUTH) ==================== */}
      {page === 'about' && (
        <main className="mx-auto w-full max-w-3xl flex-1 px-5 py-14 space-y-8">
          <div>
            <h1 className="text-3xl font-extrabold text-white">Who, What &amp; Why</h1>
            <p className="mt-3 text-base leading-relaxed text-slate-300">
              Right now, the most immediate quantum risk to cryptocurrency holders isn&apos;t broken blockchains or broken hash functions—it&apos;s{' '}
              <strong className="text-white">reused addresses with exposed public keys</strong>.
            </p>
          </div>

          <div className="space-y-6 text-sm leading-relaxed text-slate-300">
            <div>
              <h2 className="text-lg font-bold text-white">
                1. Why are spent &amp; reused addresses vulnerable?
              </h2>
              <p className="mt-1.5">
                When you receive Bitcoin at a fresh <code>P2PKH</code> or <code>P2WPKH</code> address—or fund a brand-new Ethereum account with <code>nonce = 0</code>—your public key is hidden behind a 160-bit cryptographic hash. Reversing a hash requires Grover&apos;s algorithm, which remains infeasible. However, the moment you sign an outgoing transaction, your raw{' '}
                <code>secp256k1</code> public key is broadcast permanently on-chain (in Bitcoin witness/scriptSig data, or recoverable via Ethereum <code>ecrecover</code>), making any remaining or reused balance vulnerable to Shor&apos;s algorithm.
              </p>
            </div>

            <div>
              <h2 className="text-lg font-bold text-white">
                2. Why do I supply my own fresh destination address when sweeping?
              </h2>
              <p className="mt-1.5">
                Because Quantum Hygiene is strictly non-custodial. If a website generated a destination address for you, it would have to generate a private key in your browser. Instead, you generate a fresh unused Receive address inside your own hardware wallet (Coldcard, Ledger, Trezor, Sparrow, MetaMask)—or scan an <code>xpub</code> so Quantum Hygiene derives your next unused receive index automatically—and we verify on-chain that it has zero prior spends.
              </p>
            </div>

            <div>
              <h2 className="text-lg font-bold text-white">
                3. How does Quantum Hygiene use Post-Quantum Cryptography itself?
              </h2>
              <p className="mt-1.5">
                Watch-only public metadata lives in a fast relational SQLite database without heavy at-rest encryption bloat (since zero private keys are ever stored). Application attestations and passwordless session tokens are signed using{' '}
                <strong>NIST FIPS 204 (ML-DSA-65)</strong>, audit logs are hash-chained with{' '}
                <strong>SHA3-256</strong>, and sensitive watch-only <code>xpub</code> uploads are sealed in transit with{' '}
                <strong>Hybrid X25519 + NIST FIPS 203 (ML-KEM-768)</strong>.
              </p>
            </div>
          </div>

          {/* Passwordless Account Sign-In Box */}
          <div className="rounded-lg border border-slate-800 bg-[#142235] p-6 space-y-3">
            <h2 className="text-base font-bold text-white">
              Subscriber Session (Passwordless ML-DSA-65 Token)
            </h2>
            {loggedIn ? (
              <div className="flex items-center justify-between text-xs text-emerald-300">
                <span>✓ Signed in with active ML-DSA-65 session token</span>
                <button
                  type="button"
                  onClick={() => {
                    setAuthToken(null);
                    setLoggedIn(false);
                  }}
                  className="text-slate-300 underline"
                >
                  Sign out
                </button>
              </div>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="flex gap-2">
                  <input
                    type="email"
                    placeholder="you@example.com"
                    value={loginEmail}
                    onChange={(e) => setLoginEmail(e.target.value)}
                    className="h-10 flex-1 rounded bg-[#0C1522] border border-slate-700 px-3 text-xs text-white"
                  />
                  <button
                    type="button"
                    disabled={authBusy !== null}
                    onClick={async () => {
                      if (!loginEmail.trim() || !loginEmail.includes('@')) {
                        setAuthFeedback({ kind: 'err', text: 'Enter a valid email address first.' });
                        return;
                      }
                      setAuthBusy('send');
                      setAuthFeedback(null);
                      try {
                        const r = await client.sendMagicLink(loginEmail.trim());
                        if (r.devToken) setLoginToken(r.devToken);
                        const msg = `One-time sign-in token sent to ${loginEmail.trim()}. Check your inbox and paste it on the right.`;
                        setFlashMessage(msg);
                        setAuthFeedback({ kind: 'ok', text: msg });
                      } catch (err) {
                        const msg = (err as Error).message;
                        setSearchError(msg);
                        setAuthFeedback({ kind: 'err', text: msg });
                      } finally {
                        setAuthBusy(null);
                      }
                    }}
                    className="h-10 rounded bg-slate-700 hover:bg-slate-600 disabled:opacity-60 px-3.5 text-xs font-bold text-white whitespace-nowrap"
                  >
                    {authBusy === 'send' ? 'Sending...' : 'Send Token'}
                  </button>
                </div>
                <div className="flex gap-2">
                  <input
                    type="text"
                    placeholder="One-time token..."
                    value={loginToken}
                    onChange={(e) => setLoginToken(e.target.value)}
                    className="h-10 flex-1 rounded bg-[#0C1522] border border-slate-700 px-3 text-xs tabular-mono text-white"
                  />
                  <button
                    type="button"
                    disabled={authBusy !== null}
                    onClick={async () => {
                      if (!loginToken.trim()) {
                        setAuthFeedback({ kind: 'err', text: 'Paste the one-time token from your email first.' });
                        return;
                      }
                      setAuthBusy('verify');
                      setAuthFeedback(null);
                      try {
                        const r = await client.verifyMagicLink(loginToken.trim());
                        setAuthToken(r.token);
                        setLoggedIn(true);
                        setLoginToken('');
                        const msg = `Signed in as ${r.user.email} (${r.tokenAlgorithm}).`;
                        setFlashMessage(msg);
                        setAuthFeedback({ kind: 'ok', text: msg });
                      } catch (err) {
                        const msg = (err as Error).message;
                        setSearchError(msg);
                        setAuthFeedback({ kind: 'err', text: msg });
                      } finally {
                        setAuthBusy(null);
                      }
                    }}
                    className="h-10 rounded bg-[#2B8CBE] hover:bg-[#2377A3] disabled:opacity-60 px-4 text-xs font-bold text-white whitespace-nowrap"
                  >
                    {authBusy === 'verify' ? 'Verifying...' : 'Verify'}
                  </button>
                </div>
                {authFeedback && (
                  <div
                    className={`sm:col-span-2 rounded px-3.5 py-2 text-xs ${
                      authFeedback.kind === 'ok'
                        ? 'bg-emerald-950/60 border border-emerald-500/40 text-emerald-200'
                        : 'bg-red-950/70 border border-red-500/40 text-red-200'
                    }`}
                  >
                    {authFeedback.text}
                  </div>
                )}
              </div>
            )}
          </div>
        </main>
      )}

      {/* Clean HIBP-Style Footer */}
      <footer className="border-t border-slate-800/80 bg-[#0D1520] px-4 sm:px-5 py-7 sm:py-8 text-xs text-slate-400">
        <div className="mx-auto flex max-w-5xl flex-col sm:flex-row items-center justify-between gap-4 text-center sm:text-left">
          <div className="flex items-center justify-center sm:justify-start gap-2 flex-wrap">
            <img src="/favicon.svg" alt="" className="h-5 w-5 rounded" />
            <strong className="text-slate-200">quantum hygiene</strong> — Non-Custodial Public-Key Exposure Checker &amp; Address Rotation
          </div>
          <div className="flex flex-wrap items-center justify-center gap-3 sm:gap-5">
            <span>Zero Private Keys</span>
            <span>·</span>
            <span>NIST FIPS 203 &amp; 204</span>
            <span>·</span>
            <a
              href="https://github.com/Gifted87/quantum-hygiene"
              target="_blank"
              rel="noreferrer"
              className="text-[#38BDF8] hover:underline"
            >
              GitHub
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
