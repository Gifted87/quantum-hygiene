import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  Copy,
  Download,
  KeyRound,
  Lock,
  RefreshCw,
  Shield,
  Wallet,
} from 'lucide-react';
import {
  BtcFeeRates,
  BtcNetwork,
  BtcPsbtResult,
  Chain,
  EvmBatchSweepResult,
  EvmFeeDataGwei,
  EvmNetwork,
  PUBLIC_BTC_PRESET_ADDRESSES,
  PUBLIC_EVM_PRESET_ADDRESSES,
  ScanReport,
  buildEvmBatchSweep,
  buildSweepPsbt,
  fetchLiveBtcFeeRates,
  fetchLiveEvmFeeData,
  scanBtcAddresses,
  scanBtcXpub,
  scanEvmAddresses,
} from '@quantum-hygiene/core';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from './components/ui/card';
import { Button } from './components/ui/button';
import { Badge } from './components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from './components/ui/tabs';
import { Checkbox } from './components/ui/checkbox';
import { Input, Textarea } from './components/ui/input';

declare global {
  interface Window {
    ethereum?: {
      request: (args: { method: string; params?: unknown[] }) => Promise<unknown>;
    };
  }
}

export default function App() {
  const [chain, setChain] = useState<Chain>('btc');

  // BTC state
  const [btcNetwork, setBtcNetwork] = useState<BtcNetwork>('mainnet');
  const [btcMode, setBtcMode] = useState<'xpub' | 'addresses'>('addresses');
  const [xpubInput, setXpubInput] = useState('');
  const [btcAddrsInput, setBtcAddrsInput] = useState('');
  const [btcFees, setBtcFees] = useState<BtcFeeRates | null>(null);

  // EVM state
  const [evmNetwork, setEvmNetwork] = useState<EvmNetwork>('ethereum');
  const [evmAddrsInput, setEvmAddrsInput] = useState('');
  const [connectedAccount, setConnectedAccount] = useState<string | null>(null);
  const [evmFees, setEvmFees] = useState<EvmFeeDataGwei | null>(null);

  // Report & Selection state
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [filterTab, setFilterTab] = useState<'all' | 'exposed'>('all');
  const [selectedAddrs, setSelectedAddrs] = useState<Set<string>>(new Set());

  // Sweep state
  const [destInput, setDestInput] = useState('');
  const [feeRate, setFeeRate] = useState('15');
  const [gasPrice, setGasPrice] = useState('20');
  const [psbtResult, setPsbtResult] = useState<BtcPsbtResult | null>(null);
  const [evmBatchResult, setEvmBatchResult] = useState<EvmBatchSweepResult | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [txStatus, setTxStatus] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    if (chain === 'btc') {
      fetchLiveBtcFeeRates(btcNetwork)
        .then((rates) => {
          if (!cancelled) {
            setBtcFees(rates);
            setFeeRate(String(rates.halfHourFee));
          }
        })
        .catch(() => {
          if (!cancelled) setBtcFees(null);
        });
    } else {
      fetchLiveEvmFeeData(evmNetwork)
        .then((fees) => {
          if (!cancelled) {
            setEvmFees(fees);
            setGasPrice(String(fees.maxFeePerGasGwei));
          }
        })
        .catch(() => {
          if (!cancelled) setEvmFees(null);
        });
    }
    return () => {
      cancelled = true;
    };
  }, [chain, btcNetwork, evmNetwork]);

  function resetOutputs() {
    setError(null);
    setPsbtResult(null);
    setEvmBatchResult(null);
    setTxStatus(null);
  }

  function handleChainSwitch(next: string) {
    setChain(next as Chain);
    setReport(null);
    setSelectedAddrs(new Set());
    resetOutputs();
  }

  function copyText(key: string, text: string) {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1600);
  }

  function downloadFile(filename: string, content: string, mime = 'text/plain') {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleConnectWallet() {
    resetOutputs();
    if (!window.ethereum) {
      setError('No injected EIP-1193 wallet detected in this browser.');
      return;
    }
    try {
      const accounts = (await window.ethereum.request({
        method: 'eth_requestAccounts',
      })) as string[];
      if (accounts && accounts.length > 0) {
        setConnectedAccount(accounts[0]);
        setEvmAddrsInput((prev) =>
          prev.trim() ? `${prev.trim()}\n${accounts[0]}` : accounts[0]
        );
      }
    } catch (err) {
      setError((err as Error).message || 'Wallet connection rejected.');
    }
  }

  async function executeScan(overrideAddrs?: string[]) {
    resetOutputs();
    setLoading(true);
    try {
      let res: ScanReport;
      if (chain === 'btc') {
        if (btcMode === 'xpub' && !overrideAddrs) {
          if (!xpubInput.trim()) throw new Error('Enter an xpub, ypub, or zpub key.');
          res = await scanBtcXpub({ xpub: xpubInput.trim(), gapLimit: 5 });
        } else {
          const list =
            overrideAddrs ??
            btcAddrsInput
              .split(/[\n,]+/)
              .map((s) => s.trim())
              .filter(Boolean);
          res = await scanBtcAddresses({ addresses: list, network: btcNetwork });
        }
      } else {
        const list =
          overrideAddrs ??
          evmAddrsInput
            .split(/[\n,]+/)
            .map((s) => s.trim())
            .filter(Boolean);
        res = await scanEvmAddresses({ addresses: list, network: evmNetwork });
      }

      setReport(res);
      const exposed = new Set(
        res.addresses
          .filter((a) => a.pubkeyExposed && BigInt(a.balanceSmallestUnit) > 0n)
          .map((a) => a.address)
      );
      setSelectedAddrs(exposed);

      if (res.suggestedFreshAddresses && res.suggestedFreshAddresses.length > 0) {
        setDestInput(res.suggestedFreshAddresses[0]);
      } else {
        setDestInput('');
      }
    } catch (err) {
      setError((err as Error).message || 'Live on-chain scan failed.');
    } finally {
      setLoading(false);
    }
  }

  function handleLoadPublicPreset() {
    if (chain === 'btc') {
      setBtcMode('addresses');
      setBtcNetwork('mainnet');
      setBtcAddrsInput(PUBLIC_BTC_PRESET_ADDRESSES.join('\n'));
      executeScan(PUBLIC_BTC_PRESET_ADDRESSES);
    } else {
      setEvmNetwork('ethereum');
      setEvmAddrsInput(PUBLIC_EVM_PRESET_ADDRESSES.join('\n'));
      executeScan(PUBLIC_EVM_PRESET_ADDRESSES);
    }
  }

  function toggleAddrSelection(address: string) {
    setSelectedAddrs((prev) => {
      const next = new Set(prev);
      if (next.has(address)) next.delete(address);
      else next.add(address);
      return next;
    });
  }

  function handleBuildSweep() {
    if (!report) return;
    resetOutputs();
    try {
      const chosen = Array.from(selectedAddrs);
      if (chosen.length === 0) {
        throw new Error('Select at least one address in the table above to sweep.');
      }
      if (report.chain === 'btc') {
        const dests = destInput
          .split(/[\n,]+/)
          .map((s) => s.trim())
          .filter(Boolean);
        const res = buildSweepPsbt({
          report,
          destinationAddresses: dests,
          feeRateSatPerVb: Number(feeRate) || 15,
          selectedAddresses: chosen,
        });
        setPsbtResult(res);
      } else {
        const res = buildEvmBatchSweep({
          report,
          destinationAddress: destInput.trim(),
          gasPriceGwei: Number(gasPrice) || 20,
          priorityFeeGwei: evmFees?.maxPriorityFeePerGasGwei ?? 1.5,
          selectedAddresses: chosen,
        });
        setEvmBatchResult(res);
      }
    } catch (err) {
      setError((err as Error).message || 'Failed to build sweep transaction.');
    }
  }

  async function handleSignEvmTx(txIndex: number) {
    if (!evmBatchResult || !window.ethereum) return;
    const tx = evmBatchResult.transactions[txIndex];
    try {
      setTxStatus(`Awaiting signature in wallet for ${tx.from}...`);
      const hash = (await window.ethereum.request({
        method: 'eth_sendTransaction',
        params: [tx.walletRequestParams],
      })) as string;
      setTxStatus(`Broadcasted: ${hash}`);
    } catch (err) {
      setError((err as Error).message || 'Signature rejected.');
      setTxStatus(null);
    }
  }

  const visibleAddresses = useMemo(() => {
    if (!report) return [];
    return filterTab === 'exposed'
      ? report.addresses.filter((a) => a.pubkeyExposed)
      : report.addresses;
  }, [report, filterTab]);

  const scoreBarColor =
    !report || report.quantumExposureScore === 0
      ? 'bg-emerald-500'
      : report.quantumExposureScore <= 35
      ? 'bg-sky-400'
      : report.quantumExposureScore <= 60
      ? 'bg-amber-500'
      : 'bg-red-500';

  const scoreTextColor =
    !report || report.quantumExposureScore === 0
      ? 'text-emerald-400'
      : report.quantumExposureScore <= 35
      ? 'text-sky-400'
      : report.quantumExposureScore <= 60
      ? 'text-amber-400'
      : 'text-red-400';

  const selectClass =
    'flex h-9 w-full rounded-md border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 focus-visible:outline-none focus-visible:border-zinc-500';

  return (
    <div className="min-h-screen bg-background text-foreground">
      {/* Top Navigation */}
      <header className="sticky top-0 z-20 h-13 border-b border-zinc-800/90 bg-zinc-950/90 backdrop-blur">
        <div className="mx-auto flex h-12 max-w-6xl items-center justify-between px-6">
          <div className="flex items-center gap-2.5 text-sm font-semibold tracking-tight">
            <div className="flex h-6 w-6 items-center justify-center rounded-md bg-zinc-50 text-zinc-950">
              <Shield className="h-3.5 w-3.5" />
            </div>
            <span>Quantum Hygiene</span>
          </div>
          <div className="flex items-center gap-5 text-xs text-zinc-400">
            <span className="tabular-mono">
              {chain === 'btc'
                ? btcFees
                  ? `BTC Fee: ${btcFees.halfHourFee} sat/vB`
                  : 'BTC Mainnet'
                : evmFees
                ? `Gas: ${evmFees.maxFeePerGasGwei} Gwei`
                : 'EVM RPC'}
            </span>
            <span className="inline-flex items-center gap-1.5 text-zinc-300">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
              Non-Custodial • Client-Side
            </span>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-6 py-8 pb-20">
        {/* Page Header */}
        <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
          <div>
            <h1 className="text-xl font-semibold tracking-tight text-zinc-50">
              Public-Key Exposure &amp; Address Rotation
            </h1>
            <p className="mt-1 text-xs text-zinc-400">
              Audit on-chain ECDSA/Schnorr public-key exposure and construct unsigned PSBTs or EVM batch sweeps.
            </p>
          </div>
          <Tabs value={chain} onValueChange={handleChainSwitch}>
            <TabsList>
              <TabsTrigger value="btc">Bitcoin (PSBT)</TabsTrigger>
              <TabsTrigger value="evm">EVM (Batch)</TabsTrigger>
            </TabsList>
          </Tabs>
        </div>

        {/* Why Quantum Hygiene Matters */}
        <div className="mb-5 grid grid-cols-1 gap-4 md:grid-cols-3">
          <Card>
            <CardContent className="p-4">
              <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                01 / The Immediate Risk
              </div>
              <div className="mt-1.5 text-sm font-semibold text-zinc-100">
                Exposed Public Keys on Chain
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
                Spending from a Bitcoin address or sending an EVM transaction (<span className="tabular-mono text-zinc-300">nonce &gt; 0</span>) permanently reveals your <span className="tabular-mono text-zinc-300">secp256k1</span> public key—making remaining funds vulnerable to Shor&apos;s algorithm.
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="p-4">
              <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                02 / Defense at Rest
              </div>
              <div className="mt-1.5 text-sm font-semibold text-zinc-100">
                Hashed Addresses Are Safe
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
                Unspent <span className="tabular-mono text-zinc-300">P2WPKH</span>/<span className="tabular-mono text-zinc-300">P2PKH</span> outputs and fresh <span className="tabular-mono text-zinc-300">nonce = 0</span> EVM accounts only expose a cryptographic hash on-chain. Rotating exposed funds to fresh addresses restores protection today.
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="p-4">
              <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                03 / Non-Custodial Sweep
              </div>
              <div className="mt-1.5 text-sm font-semibold text-zinc-100">
                Zero Private Key Exposure
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
                Audit any <span className="tabular-mono text-zinc-300">xpub</span>, address list, or wallet locally and export a hardware-wallet-ready <span className="tabular-mono text-zinc-300">BIP174 PSBT</span> or <span className="tabular-mono text-zinc-300">Safe Batch JSON</span> to sign offline.
              </p>
            </CardContent>
          </Card>
        </div>

        {/* Scanner Card */}
        <Card className="mb-5">
          <CardHeader className="flex-row items-center justify-between space-y-0">
            <div className="flex items-center gap-2">
              <KeyRound className="h-3.5 w-3.5 text-zinc-400" />
              <CardTitle>
                {chain === 'btc' ? 'Bitcoin UTXO & Script Scanner' : 'EVM EOA & Nonce Scanner'}
              </CardTitle>
            </div>
            <Button variant="ghost" size="sm" onClick={handleLoadPublicPreset}>
              Scan Public Mainnet Example
              <ArrowRight className="h-3 w-3" />
            </Button>
          </CardHeader>
          <CardContent className="space-y-4">
            {chain === 'btc' ? (
              <>
                <div className="grid max-w-md grid-cols-2 gap-3">
                  <div className="space-y-1.5">
                    <label className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                      Network
                    </label>
                    <select
                      className={selectClass}
                      value={btcNetwork}
                      onChange={(e) => setBtcNetwork(e.target.value as BtcNetwork)}
                    >
                      <option value="mainnet">Mainnet</option>
                      <option value="testnet">Testnet</option>
                    </select>
                  </div>
                  <div className="space-y-1.5">
                    <label className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                      Source
                    </label>
                    <select
                      className={selectClass}
                      value={btcMode}
                      onChange={(e) => setBtcMode(e.target.value as 'xpub' | 'addresses')}
                    >
                      <option value="addresses">Address List</option>
                      <option value="xpub">Extended Pubkey (xpub/zpub)</option>
                    </select>
                  </div>
                </div>

                {btcMode === 'xpub' ? (
                  <div className="space-y-1.5">
                    <label className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                      Extended Public Key
                    </label>
                    <Input
                      className="tabular-mono"
                      placeholder="zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"
                      value={xpubInput}
                      onChange={(e) => setXpubInput(e.target.value)}
                    />
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    <label className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                      Bitcoin Addresses (comma or newline separated)
                    </label>
                    <Textarea
                      className="tabular-mono"
                      rows={3}
                      placeholder="1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa&#10;bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
                      value={btcAddrsInput}
                      onChange={(e) => setBtcAddrsInput(e.target.value)}
                    />
                  </div>
                )}
              </>
            ) : (
              <>
                <div className="flex flex-wrap items-end gap-3">
                  <div className="w-52 space-y-1.5">
                    <label className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                      Network
                    </label>
                    <select
                      className={selectClass}
                      value={evmNetwork}
                      onChange={(e) => setEvmNetwork(e.target.value as EvmNetwork)}
                    >
                      <option value="ethereum">Ethereum Mainnet</option>
                      <option value="arbitrum">Arbitrum One</option>
                      <option value="optimism">OP Mainnet</option>
                      <option value="base">Base</option>
                      <option value="polygon">Polygon PoS</option>
                      <option value="sepolia">Sepolia Testnet</option>
                    </select>
                  </div>
                  <Button variant="secondary" onClick={handleConnectWallet}>
                    <Wallet className="h-3.5 w-3.5" />
                    {connectedAccount
                      ? `${connectedAccount.slice(0, 6)}...${connectedAccount.slice(-4)}`
                      : 'Connect Browser Wallet'}
                  </Button>
                </div>

                <div className="space-y-1.5">
                  <label className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                    EVM Addresses (comma or newline separated)
                  </label>
                  <Textarea
                    className="tabular-mono"
                    rows={3}
                    placeholder="0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
                    value={evmAddrsInput}
                    onChange={(e) => setEvmAddrsInput(e.target.value)}
                  />
                </div>
              </>
            )}

            <Button onClick={() => executeScan()} disabled={loading}>
              {loading && <RefreshCw className="h-3.5 w-3.5 animate-spin" />}
              {loading ? 'Querying Chain State...' : 'Run Exposure Audit'}
            </Button>
          </CardContent>
        </Card>

        {error && (
          <div className="mb-5 flex items-start gap-2.5 rounded-lg border border-red-500/35 bg-red-500/10 px-4 py-3 text-xs text-red-300">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {report && (
          <>
            {/* 4-Column Telemetry Cards */}
            <div className="mb-5 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <Card>
                <CardContent className="p-4">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                    Exposure Score
                  </div>
                  <div className={`mt-1.5 flex items-baseline gap-2 text-2xl font-semibold tabular-mono ${scoreTextColor}`}>
                    {report.quantumExposureScore}/100
                    <span className="text-xs font-medium text-zinc-400">
                      Grade {report.hygieneGrade}
                    </span>
                  </div>
                  <div className="mt-3 h-1 w-full overflow-hidden rounded-full bg-zinc-800">
                    <div
                      className={`h-full transition-all duration-300 ${scoreBarColor}`}
                      style={{ width: `${report.quantumExposureScore}%` }}
                    />
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="p-4">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                    Value at Risk
                  </div>
                  <div
                    className={`mt-1.5 text-xl font-semibold tabular-mono ${
                      report.exposedAddresses > 0 ? 'text-red-400' : 'text-emerald-400'
                    }`}
                  >
                    {report.exposedBalanceFormatted}
                  </div>
                  <div className="mt-1 text-xs text-zinc-400 tabular-mono">
                    {report.exposedPercentage}% of total
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="p-4">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                    Total Scanned
                  </div>
                  <div className="mt-1.5 text-xl font-semibold tabular-mono text-zinc-100">
                    {report.totalBalanceFormatted}
                  </div>
                  <div className="mt-1 text-xs capitalize text-zinc-400">{report.network}</div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="p-4">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                    Address Hygiene
                  </div>
                  <div className="mt-1.5 text-xl font-semibold tabular-mono text-zinc-100">
                    {report.exposedAddresses} exposed / {report.safeAddresses} safe
                  </div>
                  <div className="mt-1 text-xs text-zinc-400">
                    {report.totalAddresses} total audited
                  </div>
                </CardContent>
              </Card>
            </div>

            {/* Audited Addresses Card */}
            <Card className="mb-5">
              <CardHeader className="flex-row items-center justify-between space-y-0">
                <div>
                  <CardTitle>Audited Addresses</CardTitle>
                  <CardDescription className="mt-1">{report.summary}</CardDescription>
                </div>
                <Tabs value={filterTab} onValueChange={(v) => setFilterTab(v as 'all' | 'exposed')}>
                  <TabsList>
                    <TabsTrigger value="all">All ({report.addresses.length})</TabsTrigger>
                    <TabsTrigger value="exposed">Exposed ({report.exposedAddresses})</TabsTrigger>
                  </TabsList>
                </Tabs>
              </CardHeader>
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-zinc-800/80 text-[11px] uppercase tracking-wider text-zinc-500">
                      <th className="w-10 px-4 py-2.5 font-medium">Sweep</th>
                      <th className="px-4 py-2.5 font-medium">Address</th>
                      <th className="px-4 py-2.5 font-medium">Type</th>
                      <th className="px-4 py-2.5 font-medium">Outgoing / Nonce</th>
                      <th className="px-4 py-2.5 font-medium">Pubkey</th>
                      <th className="px-4 py-2.5 font-medium">Balance</th>
                      <th className="px-4 py-2.5 font-medium">Risk</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/70">
                    {visibleAddresses.map((a) => {
                      const canSweep =
                        BigInt(a.balanceSmallestUnit) > 0n &&
                        a.scriptOrAccountType !== 'Smart Contract';
                      return (
                        <tr key={a.address} className="hover:bg-zinc-900/40">
                          <td className="px-4 py-3">
                            <Checkbox
                              disabled={!canSweep}
                              checked={selectedAddrs.has(a.address)}
                              onCheckedChange={() => toggleAddrSelection(a.address)}
                            />
                          </td>
                          <td className="px-4 py-3">
                            <div className="tabular-mono font-medium text-zinc-100">
                              {a.address}
                            </div>
                            <div className="mt-0.5 text-[11.5px] text-zinc-400">
                              {a.explanation}
                            </div>
                          </td>
                          <td className="px-4 py-3 tabular-mono text-zinc-300">
                            {a.scriptOrAccountType}
                          </td>
                          <td className="px-4 py-3 tabular-mono text-zinc-300">
                            {a.outgoingTxCount}
                          </td>
                          <td className="px-4 py-3 tabular-mono font-medium">
                            <span className={a.pubkeyExposed ? 'text-red-400' : 'text-emerald-400'}>
                              {a.pubkeyExposed ? 'EXPOSED' : 'HASHED'}
                            </span>
                          </td>
                          <td className="px-4 py-3 tabular-mono font-semibold text-zinc-100">
                            {a.balanceFormatted}
                          </td>
                          <td className="px-4 py-3">
                            <Badge variant={a.riskLevel}>{a.riskLevel}</Badge>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </Card>

            {/* Rotation & Payload Workspace */}
            <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
              <Card className="lg:col-span-5">
                <CardHeader>
                  <div className="flex items-center gap-2">
                    <Lock className="h-3.5 w-3.5 text-zinc-400" />
                    <CardTitle>Rotation Parameters</CardTitle>
                  </div>
                  <CardDescription>
                    Sweep selected exposed funds into fresh, single-use addresses.
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="space-y-1.5">
                    <label className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                      Fresh Destination Address{report.chain === 'btc' ? '(es)' : ''}
                    </label>
                    <Input
                      className="tabular-mono"
                      placeholder={
                        report.chain === 'btc'
                          ? 'bc1q... (unspent single-use address)'
                          : '0x... (fresh nonce-0 address)'
                      }
                      value={destInput}
                      onChange={(e) => setDestInput(e.target.value)}
                    />
                  </div>

                  {report.chain === 'btc' ? (
                    <div className="space-y-2">
                      <label className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                        Fee Rate (sat/vB)
                      </label>
                      {btcFees && (
                        <div className="grid grid-cols-3 gap-2">
                          {[
                            { label: 'Economy', val: btcFees.hourFee },
                            { label: 'Standard', val: btcFees.halfHourFee },
                            { label: 'Priority', val: btcFees.fastestFee },
                          ].map((tier) => (
                            <button
                              key={tier.label}
                              type="button"
                              onClick={() => setFeeRate(String(tier.val))}
                              className={`rounded-md border px-2.5 py-2 text-left transition-colors ${
                                feeRate === String(tier.val)
                                  ? 'border-zinc-200 bg-zinc-900'
                                  : 'border-zinc-800 bg-zinc-950 hover:border-zinc-700'
                              }`}
                            >
                              <div className="text-[10px] text-zinc-400">{tier.label}</div>
                              <div className="tabular-mono text-xs font-semibold text-zinc-100">
                                {tier.val}
                              </div>
                            </button>
                          ))}
                        </div>
                      )}
                      <Input
                        type="number"
                        className="tabular-mono"
                        min="1"
                        value={feeRate}
                        onChange={(e) => setFeeRate(e.target.value)}
                      />
                    </div>
                  ) : (
                    <div className="space-y-1.5">
                      <label className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                        Max Fee Per Gas (Gwei)
                      </label>
                      <Input
                        type="number"
                        className="tabular-mono"
                        min="1"
                        step="0.1"
                        value={gasPrice}
                        onChange={(e) => setGasPrice(e.target.value)}
                      />
                    </div>
                  )}

                  <Button className="w-full" onClick={handleBuildSweep}>
                    {report.chain === 'btc'
                      ? `Build PSBT (${selectedAddrs.size} selected)`
                      : `Build Batch Sweep (${selectedAddrs.size} selected)`}
                  </Button>
                </CardContent>
              </Card>

              <Card className="lg:col-span-7">
                <CardHeader>
                  <CardTitle>
                    {report.chain === 'btc' ? 'Unsigned BIP174 PSBT' : 'Unsigned EVM Batch'}
                  </CardTitle>
                  <CardDescription>
                    Ready-to-sign payload with zero private key exposure.
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  {!psbtResult && !evmBatchResult && (
                    <div className="py-10 text-center text-xs text-zinc-500">
                      Select addresses, enter a fresh destination, and click Build to generate a ready-to-sign payload.
                    </div>
                  )}

                  {psbtResult && (
                    <Tabs defaultValue="base64">
                      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap gap-4 text-xs tabular-mono text-zinc-300">
                          <span>Inputs: {psbtResult.inputCount}</span>
                          <span>Size: {psbtResult.estimatedVbytes} vB</span>
                          <span>Fee: {psbtResult.feeSats} sats</span>
                          <span className="text-emerald-400">
                            Swept: {psbtResult.sweptSats} sats
                          </span>
                        </div>
                        <TabsList>
                          <TabsTrigger value="base64">Base64</TabsTrigger>
                          <TabsTrigger value="hex">Hex</TabsTrigger>
                        </TabsList>
                      </div>

                      <TabsContent value="base64" className="mt-0 space-y-3">
                        <pre className="max-h-48 overflow-y-auto break-all whitespace-pre-wrap rounded-md border border-zinc-800 bg-zinc-950 p-3 text-[11.5px] tabular-mono text-zinc-300">
                          {psbtResult.psbtBase64}
                        </pre>
                        <div className="flex flex-wrap gap-2">
                          <Button
                            variant="secondary"
                            onClick={() => copyText('psbt-b64', psbtResult.psbtBase64)}
                          >
                            {copiedKey === 'psbt-b64' ? (
                              <Check className="h-3.5 w-3.5" />
                            ) : (
                              <Copy className="h-3.5 w-3.5" />
                            )}
                            {copiedKey === 'psbt-b64' ? 'Copied' : 'Copy Base64'}
                          </Button>
                          <Button
                            onClick={() =>
                              downloadFile('quantum-hygiene-sweep.psbt', psbtResult.psbtBase64)
                            }
                          >
                            <Download className="h-3.5 w-3.5" />
                            Download .psbt
                          </Button>
                        </div>
                      </TabsContent>

                      <TabsContent value="hex" className="mt-0 space-y-3">
                        <pre className="max-h-48 overflow-y-auto break-all whitespace-pre-wrap rounded-md border border-zinc-800 bg-zinc-950 p-3 text-[11.5px] tabular-mono text-zinc-300">
                          {psbtResult.psbtHex}
                        </pre>
                        <Button
                          variant="secondary"
                          onClick={() => copyText('psbt-hex', psbtResult.psbtHex)}
                        >
                          {copiedKey === 'psbt-hex' ? (
                            <Check className="h-3.5 w-3.5" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                          {copiedKey === 'psbt-hex' ? 'Copied' : 'Copy Hex'}
                        </Button>
                      </TabsContent>
                    </Tabs>
                  )}

                  {evmBatchResult && (
                    <Tabs defaultValue="txs">
                      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap gap-4 text-xs tabular-mono text-zinc-300">
                          <span>Txs: {evmBatchResult.transactions.length}</span>
                          <span>Gas: {evmBatchResult.gasPriceGwei} Gwei</span>
                          <span className="text-emerald-400">
                            Swept: {evmBatchResult.totalSweptFormatted}
                          </span>
                        </div>
                        <TabsList>
                          <TabsTrigger value="txs">Transactions</TabsTrigger>
                          <TabsTrigger value="safe">Safe Batch JSON</TabsTrigger>
                        </TabsList>
                      </div>

                      {txStatus && (
                        <div className="mb-3 rounded-md border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-300">
                          {txStatus}
                        </div>
                      )}

                      <TabsContent value="txs" className="mt-0 space-y-3">
                        <div className="overflow-x-auto rounded-md border border-zinc-800">
                          <table className="w-full text-left text-xs">
                            <thead>
                              <tr className="border-b border-zinc-800 text-[11px] uppercase tracking-wider text-zinc-500">
                                <th className="px-3 py-2 font-medium">From</th>
                                <th className="px-3 py-2 font-medium">Value</th>
                                <th className="px-3 py-2 font-medium">Action</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-zinc-800/70">
                              {evmBatchResult.transactions.map((tx, idx) => (
                                <tr key={tx.from}>
                                  <td className="px-3 py-2.5 tabular-mono text-zinc-200">
                                    {tx.from}
                                  </td>
                                  <td className="px-3 py-2.5 tabular-mono text-zinc-200">
                                    {tx.valueFormatted}
                                  </td>
                                  <td className="px-3 py-2.5">
                                    <Button
                                      variant="secondary"
                                      size="sm"
                                      disabled={!window.ethereum}
                                      onClick={() => handleSignEvmTx(idx)}
                                    >
                                      Sign in Wallet
                                    </Button>
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </TabsContent>

                      <TabsContent value="safe" className="mt-0 space-y-3">
                        <pre className="max-h-48 overflow-y-auto break-all whitespace-pre-wrap rounded-md border border-zinc-800 bg-zinc-950 p-3 text-[11.5px] tabular-mono text-zinc-300">
                          {JSON.stringify(evmBatchResult.safeBatchJson, null, 2)}
                        </pre>
                      </TabsContent>

                      <div className="mt-3 flex flex-wrap gap-2">
                        <Button
                          variant="secondary"
                          onClick={() =>
                            copyText(
                              'safe',
                              JSON.stringify(evmBatchResult.safeBatchJson, null, 2)
                            )
                          }
                        >
                          {copiedKey === 'safe' ? (
                            <Check className="h-3.5 w-3.5" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                          {copiedKey === 'safe' ? 'Copied' : 'Copy Safe JSON'}
                        </Button>
                        <Button
                          onClick={() =>
                            downloadFile(
                              'quantum-hygiene-evm-sweep.json',
                              JSON.stringify(evmBatchResult, null, 2),
                              'application/json'
                            )
                          }
                        >
                          <Download className="h-3.5 w-3.5" />
                          Download Batch JSON
                        </Button>
                      </div>
                    </Tabs>
                  )}
                </CardContent>
              </Card>
            </div>
          </>
        )}
      </main>
    </div>
  );
}
