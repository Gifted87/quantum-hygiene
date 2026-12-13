import { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import {
  BtcFeeRates,
  BtcPsbtResult,
  DestinationFreshnessResult,
  EvmBatchSweepResult,
  EvmFeeDataGwei,
  ScanReport,
  buildEvmBatchSweep,
  buildPrivacyRotationPsbts,
  buildSweepPsbt,
} from '@quantum-hygiene/core';
import { client } from './client';

interface OneClickSweepProps {
  report: ScanReport;
  auditId: string | null;
  btcFees: BtcFeeRates | null;
  evmFees: EvmFeeDataGwei | null;
  onSaved?: () => void;
  onRecheck?: () => void;
}

type BtcWalletId = 'ledger' | 'trezor' | 'sparrow' | 'coldcard' | 'bluewallet' | 'electrum';
type EvmWalletId = 'metamask' | 'hardware' | 'safe' | 'mobile';

interface WalletGuide {
  id: string;
  label: string;
  defaultMethod: 'direct' | 'psbt';
  getFreshAddressSteps: string[];
  signPsbtSteps: string[];
  directSendSteps: string[];
}

const BTC_WALLET_GUIDES: Record<BtcWalletId, WalletGuide> = {
  ledger: {
    id: 'ledger',
    label: 'Ledger',
    defaultMethod: 'direct',
    getFreshAddressSteps: [
      'Open Ledger Live and select your Bitcoin account.',
      'Click "Receive" in the left menu and confirm the address on your Ledger screen.',
      'Ledger automatically gives you a brand-new unused bc1q... address — copy and paste it below.',
    ],
    signPsbtSteps: [
      'Ledger Live does not import .PSBT files directly — connect your Ledger to Sparrow Wallet (free desktop app).',
      'In Sparrow: File → Open Transaction → select the downloaded .psbt file.',
      'Click "Sign" on your Ledger device, then click "Broadcast Transaction".',
    ],
    directSendSteps: [
      'In Ledger Live, open your Bitcoin account and click "Send".',
      'Paste (or scan) your verified fresh bc1q... address below as the recipient.',
      'Toggle "Send Max" so 100% of exposed coins move, set the fee rate, and approve on your Ledger.',
    ],
  },
  trezor: {
    id: 'trezor',
    label: 'Trezor',
    defaultMethod: 'direct',
    getFreshAddressSteps: [
      'Open Trezor Suite and select your Bitcoin account.',
      'Click "Receive" → "Show full address" and verify it on your Trezor screen.',
      'Copy that fresh bc1q... address and paste it below.',
    ],
    signPsbtSteps: [
      'Connect your Trezor to Sparrow Wallet or Electrum (Trezor Suite uses direct Send).',
      'Import the downloaded .psbt file, verify the destination address on your Trezor screen, and sign.',
      'Click "Broadcast" to send the sweep transaction.',
    ],
    directSendSteps: [
      'In Trezor Suite, click "Send" on your Bitcoin account.',
      'Paste your verified fresh bc1q... address below as the destination.',
      'Click "Send max", confirm the transaction on your Trezor device, and broadcast.',
    ],
  },
  sparrow: {
    id: 'sparrow',
    label: 'Sparrow',
    defaultMethod: 'psbt',
    getFreshAddressSteps: [
      'Open your wallet in Sparrow and click the "Receive" tab on the left.',
      'Click "Get Next Address" to get a brand-new unused bc1q... address.',
      'Copy it and paste it below.',
    ],
    signPsbtSteps: [
      'Click "Download .PSBT File" below.',
      'In Sparrow, go to File → Open Transaction → File and pick the downloaded .psbt.',
      'Verify the destination matches your Receive tab, click "Sign", then "Broadcast Transaction".',
    ],
    directSendSteps: [
      'In Sparrow, open the "Send" tab and paste your verified fresh address.',
      'Click "Max" next to Amount, create the transaction, sign, and broadcast.',
    ],
  },
  coldcard: {
    id: 'coldcard',
    label: 'Coldcard',
    defaultMethod: 'psbt',
    getFreshAddressSteps: [
      'On your Coldcard (or paired Sparrow/Nunchuk watch-only wallet), open "Address Explorer" → SegWit (bc1q...).',
      'Pick the first unused receive address (0 transactions) and paste it below.',
    ],
    signPsbtSteps: [
      'Click "Download .PSBT File" and copy it to your microSD card (or scan the QR on Coldcard Q).',
      'On Coldcard: select "Ready To Sign" → verify the output address & fee → press OK.',
      'Broadcast the signed transaction via Sparrow, Electrum, or mempool.space/tx/push.',
    ],
    directSendSteps: [
      'Coldcard signs PSBTs air-gapped — switch to the "Unsigned .PSBT" tab for the easiest flow.',
    ],
  },
  bluewallet: {
    id: 'bluewallet',
    label: 'BlueWallet',
    defaultMethod: 'psbt',
    getFreshAddressSteps: [
      'Open your Bitcoin wallet in BlueWallet and tap "Receive".',
      'BlueWallet displays a fresh unused bc1q... address — tap it to copy and paste it below.',
    ],
    signPsbtSteps: [
      'Tap "Send" → "..." (top right) → "Sign a transaction" in BlueWallet.',
      'Scan the PSBT QR code below (or import the .psbt file).',
      'Review the amount & fee, then tap "Sign & Broadcast".',
    ],
    directSendSteps: [
      'In BlueWallet, tap "Send" and scan the verified fresh address QR below.',
      'Tap "Use full balance", pick your fee rate, and tap "Send Now".',
    ],
  },
  electrum: {
    id: 'electrum',
    label: 'Electrum',
    defaultMethod: 'psbt',
    getFreshAddressSteps: [
      'Open Electrum and click the "Receive" tab (or View → Show Addresses → pick an unused green Receiving address).',
      'Copy the fresh bc1q... address and paste it below.',
    ],
    signPsbtSteps: [
      'Click "Download .PSBT File" (or Copy Base64) below.',
      'In Electrum: Tools → Load transaction → From file (or From text).',
      'Verify the destination address, click "Sign", then click "Broadcast".',
    ],
    directSendSteps: [
      'In Electrum, open the "Send" tab, paste your verified fresh address, click "Max", then Pay → Sign → Broadcast.',
    ],
  },
};

const EVM_WALLET_GUIDES: Record<EvmWalletId, WalletGuide> = {
  metamask: {
    id: 'metamask',
    label: 'MetaMask / Rabby',
    defaultMethod: 'psbt',
    getFreshAddressSteps: [
      'Open MetaMask (or Rabby) and click your account name at the top.',
      'Click "+ Add account or hardware wallet" → "Add a new Ethereum account".',
      'Copy that brand-new 0x... address (it has 0 outgoing transactions / nonce 0) and paste it below.',
    ],
    signPsbtSteps: [
      'Switch MetaMask back to your OLD exposed account.',
      'Click "Sign in Wallet" on each row below (ERC-20 tokens automatically move before ETH so gas never runs out).',
      'Approve each prompt in MetaMask — your private key never leaves your browser wallet.',
    ],
    directSendSteps: [],
  },
  hardware: {
    id: 'hardware',
    label: 'Ledger / Trezor',
    defaultMethod: 'psbt',
    getFreshAddressSteps: [
      'In Ledger Live or Trezor Suite, click "+ Add Account" → Ethereum to create a fresh unused account.',
      'Verify the new 0x... address on your hardware screen and paste it below.',
    ],
    signPsbtSteps: [
      'Connect your Ledger/Trezor through MetaMask or Rabby, then click "Sign in Wallet" below.',
      'Or move ERC-20 tokens first and native ETH last directly inside Ledger Live / Trezor Suite to your verified fresh 0x... address.',
    ],
    directSendSteps: [],
  },
  safe: {
    id: 'safe',
    label: 'Safe Multisig',
    defaultMethod: 'psbt',
    getFreshAddressSteps: [
      'Create a fresh unused 0x... destination wallet (or new Safe) with 0 prior outgoing transactions.',
      'Paste that destination address below to verify it is fresh on-chain.',
    ],
    signPsbtSteps: [
      'Click "Download Safe Batch JSON" below.',
      'Open app.safe.global → Apps → Transaction Builder → drag & drop the JSON file.',
      'Collect multisig signer approvals and execute the batch.',
    ],
    directSendSteps: [],
  },
  mobile: {
    id: 'mobile',
    label: 'Coinbase / Mobile',
    defaultMethod: 'psbt',
    getFreshAddressSteps: [
      'In your mobile wallet, create a second/fresh Ethereum account (must have 0 prior sent transactions).',
      'Copy its 0x... address and paste it below to verify it is unexposed.',
    ],
    signPsbtSteps: [
      'Important: Send all ERC-20 tokens (USDC, USDT, WETH, etc.) to the fresh address FIRST.',
      'Once tokens confirm, send your remaining native ETH last so you always have ETH for gas.',
    ],
    directSendSteps: [],
  },
};

export function OneClickSweep({
  report,
  auditId,
  btcFees,
  evmFees,
  onSaved,
  onRecheck,
}: OneClickSweepProps) {
  const [btcWallet, setBtcWallet] = useState<BtcWalletId>('ledger');
  const [evmWallet, setEvmWallet] = useState<EvmWalletId>('metamask');
  const [btcMethod, setBtcMethod] = useState<'direct' | 'psbt'>('direct');

  const [destination, setDestination] = useState(report.suggestedFreshAddresses?.[0] || '');
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [privacyOneToOne, setPrivacyOneToOne] = useState(false);
  const [feeRate, setFeeRate] = useState(String(btcFees?.halfHourFee || 8));
  const [gasPrice, setGasPrice] = useState(String(evmFees?.maxFeePerGasGwei || 15));

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [freshCheck, setFreshCheck] = useState<DestinationFreshnessResult | null>(null);
  const [freshAddrQr, setFreshAddrQr] = useState<string>('');
  const [psbts, setPsbts] = useState<BtcPsbtResult[]>([]);
  const [evmBatch, setEvmBatch] = useState<EvmBatchSweepResult | null>(null);
  const [pqcSeal, setPqcSeal] = useState<{
    id: string;
    payloadSha3: string;
    mldsaSigHex: string;
  } | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string>('');
  const [copied, setCopied] = useState<string | null>(null);
  const [walletStatus, setWalletStatus] = useState<string | null>(null);

  const activeGuide =
    report.chain === 'btc' ? BTC_WALLET_GUIDES[btcWallet] : EVM_WALLET_GUIDES[evmWallet];

  useEffect(() => {
    setDestination(report.suggestedFreshAddresses?.[0] || '');
    setPsbts([]);
    setEvmBatch(null);
    setFreshCheck(null);
    setFreshAddrQr('');
    setError(null);
    setPqcSeal(null);
  }, [report]);

  useEffect(() => {
    if (btcFees) setFeeRate(String(btcFees.halfHourFee));
  }, [btcFees]);

  useEffect(() => {
    if (evmFees) setGasPrice(String(evmFees.maxFeePerGasGwei));
  }, [evmFees]);

  useEffect(() => {
    if (psbts.length > 0) {
      const chunk = psbts[0].psbtBase64.slice(0, 220);
      QRCode.toDataURL(`UR:CRYPTO-PSBT/${chunk}`, {
        margin: 1,
        width: 176,
        color: { dark: '#0F172A', light: '#FFFFFF' },
      })
        .then(setQrDataUrl)
        .catch(() => {});
    }
  }, [psbts]);

  useEffect(() => {
    if (freshCheck?.isFresh) {
      const uri = report.chain === 'btc' ? `bitcoin:${freshCheck.address}` : freshCheck.address;
      QRCode.toDataURL(uri, {
        margin: 1,
        width: 148,
        color: { dark: '#0F172A', light: '#FFFFFF' },
      })
        .then(setFreshAddrQr)
        .catch(() => {});
    } else {
      setFreshAddrQr('');
    }
  }, [freshCheck, report.chain]);

  const exposedSources = report.addresses.filter(
    (a) =>
      a.pubkeyExposed &&
      BigInt(a.balanceSmallestUnit) > 0n &&
      !a.scriptOrAccountType.startsWith('Smart Contract') &&
      !a.scriptOrAccountType.startsWith('Safe')
  );

  function selectBtcWallet(id: BtcWalletId) {
    setBtcWallet(id);
    setBtcMethod(BTC_WALLET_GUIDES[id].defaultMethod);
  }

  function copyText(key: string, value: string) {
    navigator.clipboard.writeText(value);
    setCopied(key);
    setTimeout(() => setCopied(null), 1600);
  }

  async function handleBuildOrVerify() {
    setError(null);
    setFreshCheck(null);
    setPsbts([]);
    setEvmBatch(null);

    const destList = destination
      .split(/[\n,]+/)
      .map((d) => d.trim())
      .filter(Boolean);

    if (destList.length === 0) {
      setError(
        report.chain === 'btc'
          ? 'Follow Step 1 above to copy a brand-new Receive address (bc1q...) from your wallet and paste it here.'
          : 'Follow Step 1 above to create a brand-new Ethereum account (0x... with 0 sent transactions) and paste it here.'
      );
      return;
    }

    if (
      exposedSources.some((s) =>
        destList.some((d) => d.toLowerCase() === s.address.toLowerCase())
      )
    ) {
      setError(
        'That is the same exposed address you are trying to leave! Generate a brand-new Receive address in Step 1.'
      );
      return;
    }

    setBusy(true);
    try {
      // 1. Live On-Chain Destination Freshness Verification
      for (const addr of destList) {
        const check = await client.verifyDestination(report.chain, addr, report.network);
        setFreshCheck(check);
        if (!check.isFresh) {
          throw new Error(`Unsafe destination blocked: ${check.reason}`);
        }
      }

      // If user chose the simple "Send Directly in My Wallet" mode on BTC, we just verify freshness
      // and unlock Step 3 with the verified address QR + Send Max checklist.
      if (report.chain === 'btc' && btcMethod === 'direct') {
        return;
      }

      const sourceAddrs = exposedSources.map((s) => s.address);

      // 2. Client-Side Unsigned Payload Construction (Zero Private Keys)
      if (report.chain === 'btc') {
        const rate = Number(feeRate) || 8;
        const built =
          privacyOneToOne && destList.length >= sourceAddrs.length
            ? buildPrivacyRotationPsbts({
                report,
                destinationAddresses: destList,
                feeRateSatPerVb: rate,
                selectedAddresses: sourceAddrs,
              })
            : [
                buildSweepPsbt({
                  report,
                  destinationAddresses: destList,
                  feeRateSatPerVb: rate,
                  selectedAddresses: sourceAddrs,
                }),
              ];

        setPsbts(built);
        const totalFee = built.reduce((sum, b) => sum + BigInt(b.feeSats), 0n).toString();
        const seal = await client.saveMigration({
          auditRunId: auditId,
          chain: 'btc',
          network: report.network,
          privacyMode: privacyOneToOne ? 'one_to_one' : 'consolidated',
          sourceAddresses: sourceAddrs,
          destAddresses: destList,
          feeRateLabel: `${rate} sat/vB`,
          estimatedFeeRaw: totalFee,
          payloadFormat: 'bip174_psbt',
          payloadText: built.map((b) => b.psbtBase64).join('\n'),
        });
        setPqcSeal(seal);
        onSaved?.();
      } else {
        const gwei = Number(gasPrice) || 15;
        const built = buildEvmBatchSweep({
          report,
          destinationAddress: destList[0],
          gasPriceGwei: gwei,
          priorityFeeGwei: evmFees?.maxPriorityFeePerGasGwei ?? 1.5,
          selectedAddresses: sourceAddrs,
        });
        setEvmBatch(built);
        const seal = await client.saveMigration({
          auditRunId: auditId,
          chain: 'evm',
          network: report.network,
          privacyMode: 'consolidated',
          sourceAddresses: sourceAddrs,
          destAddresses: [destList[0]],
          feeRateLabel: `${gwei} Gwei`,
          estimatedFeeRaw: built.totalGasCostWei,
          payloadFormat: 'evm_batch',
          payloadText: JSON.stringify(built.safeBatchJson),
        });
        setPqcSeal(seal);
        onSaved?.();
      }
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function downloadFile(filename: string, text: string, mime = 'text/plain') {
    const blob = new Blob([text], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function signEvmInBrowser(idx: number) {
    if (!evmBatch || !window.ethereum) return;
    const tx = evmBatch.transactions[idx];
    try {
      setWalletStatus(`Waiting for wallet signature (${tx.assetSymbol || 'ETH'})...`);
      const txHash = (await window.ethereum.request({
        method: 'eth_sendTransaction',
        params: [tx.walletRequestParams],
      })) as string;
      setWalletStatus(`Broadcasted transaction: ${txHash}`);
    } catch (err) {
      setError((err as Error).message || 'Signature cancelled.');
      setWalletStatus(null);
    }
  }

  if (exposedSources.length === 0) return null;

  const step3Ready =
    (report.chain === 'btc' && btcMethod === 'direct' && Boolean(freshCheck?.isFresh)) ||
    psbts.length > 0 ||
    Boolean(evmBatch);

  const currentStep = step3Ready ? 3 : destination.trim().length > 10 ? 2 : 1;

  return (
    <div className="mx-auto mt-6 sm:mt-7 max-w-3xl rounded-lg border border-slate-700/80 bg-[#132032] p-4 sm:p-6 text-left shadow-2xl space-y-5">
      {/* Header + Plain-English Visual Concept */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-slate-800 pb-4">
        <div className="min-w-0">
          <h3 className="text-base sm:text-lg font-extrabold text-white">
            How to fix this in 3 easy steps
          </h3>
          <p className="mt-0.5 text-xs text-slate-300">
            Move your funds from your exposed address to a brand-new address inside your own wallet.{' '}
            <strong className="text-white">We never see your private keys.</strong>
          </p>
        </div>

        {/* Visual Mini-Diagram: Old Exposed -> Fresh Safe */}
        <div className="flex flex-wrap items-center gap-1.5 sm:gap-2 rounded-md border border-slate-700/70 bg-[#0D1726] px-2.5 sm:px-3 py-1.5 text-[11px] font-semibold">
          <span className="text-red-300">Old (Key Exposed)</span>
          <span className="text-slate-500">──▶</span>
          <span className="text-emerald-300">New (Key Hidden)</span>
        </div>
      </div>

      {/* 3-Step Visual Progress Bar */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs">
        {[
          { num: 1, title: 'Pick wallet & get new address' },
          { num: 2, title: report.chain === 'btc' && btcMethod === 'direct' ? 'Verify address is safe' : 'Verify & build sweep' },
          { num: 3, title: 'Send & confirm safe' },
        ].map((s) => {
          const done = currentStep > s.num;
          const active = currentStep === s.num;
          return (
            <div
              key={s.num}
              className={`flex items-center gap-2 rounded-md border px-2.5 py-2 ${
                done
                  ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-200'
                  : active
                  ? 'border-[#38BDF8]/60 bg-[#0F2136] text-white'
                  : 'border-slate-800 bg-[#0D1726]/60 text-slate-500'
              }`}
            >
              <span
                className={`flex h-5 w-5 shrink-0 items-center justify-center rounded-full text-[11px] font-bold ${
                  done
                    ? 'bg-emerald-500 text-slate-950'
                    : active
                    ? 'bg-[#2B8CBE] text-white'
                    : 'bg-slate-800 text-slate-400'
                }`}
              >
                {done ? '✓' : s.num}
              </span>
              <span className="font-semibold leading-tight">{s.title}</span>
            </div>
          );
        })}
      </div>

      {/* STEP 1: Wallet Picker + Exact Instructions to Get a Fresh Address */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-bold uppercase tracking-wider text-[#38BDF8]">
            Step 1 — Which wallet holds these funds?
          </span>
          {report.suggestedFreshAddresses && report.suggestedFreshAddresses.length > 0 && (
            <span className="rounded bg-emerald-500/15 border border-emerald-500/30 px-2 py-0.5 text-[11px] font-semibold text-emerald-300">
              ✓ Fresh address auto-filled from your xpub
            </span>
          )}
        </div>

        <div className="grid grid-cols-2 sm:flex sm:flex-wrap gap-2">
          {report.chain === 'btc'
            ? (Object.values(BTC_WALLET_GUIDES) as WalletGuide[]).map((w) => (
                <button
                  key={w.id}
                  type="button"
                  onClick={() => selectBtcWallet(w.id as BtcWalletId)}
                  className={`rounded-md px-3 py-2 sm:py-1.5 text-xs font-bold transition-colors ${
                    btcWallet === w.id
                      ? 'bg-[#2B8CBE] text-white shadow'
                      : 'bg-[#0D1726] text-slate-300 border border-slate-700 hover:border-slate-500'
                  }`}
                >
                  {w.label}
                </button>
              ))
            : (Object.values(EVM_WALLET_GUIDES) as WalletGuide[]).map((w) => (
                <button
                  key={w.id}
                  type="button"
                  onClick={() => setEvmWallet(w.id as EvmWalletId)}
                  className={`rounded-md px-3 py-2 sm:py-1.5 text-xs font-bold transition-colors ${
                    evmWallet === w.id
                      ? 'bg-[#2B8CBE] text-white shadow'
                      : 'bg-[#0D1726] text-slate-300 border border-slate-700 hover:border-slate-500'
                  }`}
                >
                  {w.label}
                </button>
              ))}
        </div>

        {/* Exact Button-by-Button Instructions for Selected Wallet */}
        <div className="rounded-md border border-slate-700/70 bg-[#0D1726] p-3.5">
          <div className="text-xs font-bold text-white">
            How to get a fresh address in {activeGuide.label}:
          </div>
          <ol className="mt-2 space-y-1.5 text-xs text-slate-300 list-decimal list-inside">
            {activeGuide.getFreshAddressSteps.map((step, i) => (
              <li key={i} className="leading-relaxed">
                {step}
              </li>
            ))}
          </ol>
        </div>
      </div>

      {/* STEP 2: Paste Fresh Address + Choose Beginner vs PSBT Mode */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-bold uppercase tracking-wider text-[#38BDF8]">
            Step 2 — Paste your fresh address &amp; check it
          </span>

          {report.chain === 'btc' && (
            <div className="flex w-full sm:w-auto rounded-md border border-slate-700 bg-[#0D1726] p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => {
                  setBtcMethod('direct');
                  setPsbts([]);
                }}
                className={`flex-1 sm:flex-initial rounded px-2.5 py-1.5 sm:py-1 font-bold transition-colors ${
                  btcMethod === 'direct'
                    ? 'bg-[#2B8CBE] text-white'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                Simple (Send in {activeGuide.label})
              </button>
              <button
                type="button"
                onClick={() => setBtcMethod('psbt')}
                className={`flex-1 sm:flex-initial rounded px-2.5 py-1.5 sm:py-1 font-bold transition-colors ${
                  btcMethod === 'psbt'
                    ? 'bg-[#2B8CBE] text-white'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                Advanced (.PSBT)
              </button>
            </div>
          )}
        </div>

        <div className="flex flex-col sm:flex-row overflow-hidden rounded-md shadow-md">
          <input
            type="text"
            className="h-12 min-w-0 flex-1 bg-white px-4 text-sm text-slate-900 placeholder:text-slate-400 tabular-mono focus:outline-none"
            placeholder={
              report.chain === 'btc'
                ? 'Paste your new bc1q... Receive address here'
                : 'Paste your new 0x... account address here'
            }
            value={destination}
            onChange={(e) => setDestination(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && handleBuildOrVerify()}
          />
          <button
            type="button"
            disabled={busy}
            onClick={handleBuildOrVerify}
            className="h-12 bg-[#2B8CBE] hover:bg-[#2276A3] disabled:opacity-50 px-6 text-sm font-bold text-white transition-colors whitespace-nowrap"
          >
            {busy
              ? 'Checking On-Chain...'
              : report.chain === 'btc' && btcMethod === 'direct'
              ? 'Verify Safe Address'
              : report.chain === 'btc'
              ? 'Verify & Build .PSBT'
              : 'Verify & Build Sweep'}
          </button>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
          {(report.chain === 'evm' || btcMethod === 'psbt') ? (
            <button
              type="button"
              onClick={() => setShowAdvanced((v) => !v)}
              className="underline hover:text-slate-200"
            >
              {showAdvanced ? 'Hide fee & privacy options' : 'Fee & privacy options'} (
              {report.chain === 'btc' ? `${feeRate} sat/vB` : `${gasPrice} Gwei`})
            </button>
          ) : (
            <span>
              Recommended fee right now:{' '}
              <strong className="text-slate-200">{feeRate} sat/vB</strong>
            </span>
          )}
          {freshCheck?.isFresh && (
            <span className="text-emerald-300 font-semibold">
              ✓ Verified fresh on-chain (0 prior spends)
            </span>
          )}
        </div>

        {showAdvanced && (
          <div className="flex flex-wrap items-center gap-4 rounded bg-[#0E1826] p-3 text-xs text-slate-300 border border-slate-800">
            {report.chain === 'btc' ? (
              <>
                <label className="flex items-center gap-2">
                  <span>Fee (sat/vB):</span>
                  <input
                    type="number"
                    min="1"
                    value={feeRate}
                    onChange={(e) => setFeeRate(e.target.value)}
                    className="w-20 rounded bg-slate-900 border border-slate-700 px-2 py-1 tabular-mono text-white"
                  />
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={privacyOneToOne}
                    onChange={(e) => setPrivacyOneToOne(e.target.checked)}
                  />
                  <span>
                    1-to-1 Privacy Rotation (separate PSBT per address; comma-separate destinations)
                  </span>
                </label>
              </>
            ) : (
              <label className="flex items-center gap-2">
                <span>Max Gas (Gwei):</span>
                <input
                  type="number"
                  min="1"
                  step="0.1"
                  value={gasPrice}
                  onChange={(e) => setGasPrice(e.target.value)}
                  className="w-24 rounded bg-slate-900 border border-slate-700 px-2 py-1 tabular-mono text-white"
                />
                <span className="text-slate-400">
                  (ERC-20 tokens automatically transfer before native ETH)
                </span>
              </label>
            )}
          </div>
        )}

        {error && (
          <div className="rounded border border-red-400/40 bg-red-950/60 px-3.5 py-2.5 text-xs text-red-200">
            {error}
          </div>
        )}
      </div>

      {/* STEP 3A: Simple Direct-Send Instructions (Beginner BTC Mode) */}
      {report.chain === 'btc' && btcMethod === 'direct' && freshCheck?.isFresh && (
        <div className="space-y-4 border-t border-slate-700/70 pt-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-bold uppercase tracking-wider text-emerald-300">
              Step 3 — Send your exposed balance in {activeGuide.label}
            </span>
            {onRecheck && (
              <button
                type="button"
                onClick={onRecheck}
                className="rounded border border-emerald-500/40 bg-emerald-950/40 hover:bg-emerald-900/50 px-3 py-1 text-xs font-bold text-emerald-200"
              >
                I sent it — Re-check my address →
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-12 gap-4 items-center rounded-md border border-emerald-500/30 bg-[#0C1928] p-4">
            <div className="sm:col-span-8 space-y-3">
              <ol className="space-y-1.5 text-xs text-slate-200 list-decimal list-inside">
                {activeGuide.directSendSteps.map((s, i) => (
                  <li key={i} className="leading-relaxed">
                    {s}
                  </li>
                ))}
              </ol>

              <div className="rounded bg-[#08101A] border border-slate-800 p-2.5">
                <div className="text-[11px] text-slate-400">Verified Safe Destination:</div>
                <div className="mt-0.5 flex items-center justify-between gap-2">
                  <span className="tabular-mono text-xs text-emerald-300 break-all">
                    {freshCheck.address}
                  </span>
                  <button
                    type="button"
                    onClick={() => copyText('dest', freshCheck.address)}
                    className="shrink-0 rounded bg-slate-700 hover:bg-slate-600 px-2.5 py-1 text-[11px] font-bold text-white"
                  >
                    {copied === 'dest' ? 'Copied!' : 'Copy'}
                  </button>
                </div>
              </div>
            </div>

            {freshAddrQr && (
              <div className="sm:col-span-4 flex flex-col items-center">
                <img
                  src={freshAddrQr}
                  alt="Verified fresh destination QR"
                  className="h-32 w-32 rounded bg-white p-1"
                />
                <span className="mt-1.5 text-[11px] text-slate-400 text-center">
                  Scan in mobile wallet
                </span>
              </div>
            )}
          </div>
        </div>
      )}

      {/* STEP 3B: Generated BTC PSBT Output */}
      {psbts.length > 0 && (
        <div className="space-y-4 border-t border-slate-700/70 pt-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-bold uppercase tracking-wider text-emerald-300">
              Step 3 — Sign &amp; Broadcast in {activeGuide.label}
            </span>
            {onRecheck && (
              <button
                type="button"
                onClick={onRecheck}
                className="rounded border border-emerald-500/40 bg-emerald-950/40 hover:bg-emerald-900/50 px-3 py-1 text-xs font-bold text-emerald-200"
              >
                I broadcasted — Re-check my address →
              </button>
            )}
          </div>

          <div className="rounded-md border border-slate-700/70 bg-[#0D1726] p-3.5">
            <ol className="space-y-1.5 text-xs text-slate-200 list-decimal list-inside">
              {activeGuide.signPsbtSteps.map((step, i) => (
                <li key={i} className="leading-relaxed">
                  {step}
                </li>
              ))}
            </ol>
          </div>

          {psbts.map((p, idx) => (
            <div key={idx} className="grid grid-cols-1 md:grid-cols-12 gap-4 items-center">
              <div className="md:col-span-8 space-y-2.5">
                <div className="flex flex-wrap gap-3 text-xs tabular-mono text-slate-300">
                  <span>
                    Inputs: <strong>{p.inputCount}</strong>
                  </span>
                  <span>
                    Size: <strong>{p.estimatedVbytes} vB</strong>
                  </span>
                  <span>
                    Fee: <strong>{p.feeSats} sats</strong>
                  </span>
                  <span className="text-emerald-300">
                    Net Swept: <strong>{p.sweptSats} sats</strong>
                  </span>
                </div>
                <pre className="max-h-24 overflow-y-auto break-all whitespace-pre-wrap rounded bg-[#0B131E] border border-slate-800 p-2.5 text-[11px] tabular-mono text-slate-200">
                  {p.psbtBase64}
                </pre>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() =>
                      downloadFile(`quantum-hygiene-sweep-${idx + 1}.psbt`, p.psbtBase64)
                    }
                    className="rounded bg-[#2B8CBE] hover:bg-[#2276A3] px-4 py-2 text-xs font-bold text-white"
                  >
                    Download .PSBT File
                  </button>
                  <button
                    type="button"
                    onClick={() => copyText(`psbt-${idx}`, p.psbtBase64)}
                    className="rounded bg-slate-700 hover:bg-slate-600 px-3.5 py-2 text-xs font-semibold text-white"
                  >
                    {copied === `psbt-${idx}` ? 'Copied Base64!' : 'Copy Base64'}
                  </button>
                  {pqcSeal && (
                    <button
                      type="button"
                      onClick={() =>
                        downloadFile(
                          `quantum-hygiene-${pqcSeal.id}.mldsa65.json`,
                          JSON.stringify(pqcSeal, null, 2),
                          'application/json'
                        )
                      }
                      className="rounded border border-slate-600 hover:bg-slate-800 px-3 py-2 text-xs text-slate-300"
                    >
                      ML-DSA-65 Proof (.json)
                    </button>
                  )}
                </div>
              </div>

              {idx === 0 && qrDataUrl && (
                <div className="md:col-span-4 flex flex-col items-center">
                  <img
                    src={qrDataUrl}
                    alt="Air-gapped BC-UR PSBT QR"
                    className="h-36 w-36 rounded bg-white p-1"
                  />
                  <span className="mt-1 text-[11px] text-slate-400">
                    Coldcard / BlueWallet / Jade QR
                  </span>
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {/* STEP 3C: Generated EVM Batch Output */}
      {evmBatch && (
        <div className="space-y-3 border-t border-slate-700/70 pt-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-bold uppercase tracking-wider text-emerald-300">
              Step 3 — Sign &amp; Broadcast in {activeGuide.label}
            </span>
            {onRecheck && (
              <button
                type="button"
                onClick={onRecheck}
                className="rounded border border-emerald-500/40 bg-emerald-950/40 hover:bg-emerald-900/50 px-3 py-1 text-xs font-bold text-emerald-200"
              >
                I sent it — Re-check my address →
              </button>
            )}
          </div>

          <div className="rounded-md border border-slate-700/70 bg-[#0D1726] p-3.5">
            <ol className="space-y-1.5 text-xs text-slate-200 list-decimal list-inside">
              {activeGuide.signPsbtSteps.map((step, i) => (
                <li key={i} className="leading-relaxed">
                  {step}
                </li>
              ))}
            </ol>
          </div>

          {walletStatus && (
            <div className="rounded bg-slate-800 px-3 py-2 text-xs text-sky-300 tabular-mono">
              {walletStatus}
            </div>
          )}

          <div className="space-y-2">
            {evmBatch.transactions.map((tx, idx) => (
              <div
                key={`${tx.from}-${tx.nonce}`}
                className="flex flex-wrap items-center justify-between gap-2 rounded bg-[#0B131E] border border-slate-800 px-3.5 py-2.5 text-xs"
              >
                <span className="tabular-mono text-slate-200">
                  #{idx + 1} [{tx.assetSymbol || 'ETH'}] {tx.from.slice(0, 10)}... →{' '}
                  <strong className="text-emerald-300">{tx.valueFormatted}</strong>
                </span>
                <button
                  type="button"
                  disabled={!window.ethereum}
                  onClick={() => signEvmInBrowser(idx)}
                  className="rounded bg-[#2B8CBE] hover:bg-[#2276A3] disabled:opacity-40 px-3 py-1.5 font-bold text-white"
                >
                  {window.ethereum ? 'Sign in Wallet' : 'Connect Browser Wallet'}
                </button>
              </div>
            ))}
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() =>
                downloadFile(
                  'quantum-hygiene-safe-batch.json',
                  JSON.stringify(evmBatch.safeBatchJson, null, 2),
                  'application/json'
                )
              }
              className="rounded bg-slate-700 hover:bg-slate-600 px-4 py-2 text-xs font-bold text-white"
            >
              Download Safe Batch JSON
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
