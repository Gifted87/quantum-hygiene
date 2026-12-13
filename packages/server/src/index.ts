import { serve } from '@hono/node-server';
import { QuantumHygieneDb } from './db.js';
import { createApp } from './app.js';
import { activeEmailProvider, publicBaseUrl, startWatchtowerScheduler } from './watchtower.js';

async function main() {
  const port = Number(process.env.PORT || 8787);
  const store = await QuantumHygieneDb.open();
  const app = createApp(store);

  console.log(
    `Quantum Hygiene Hosted API + ${store.dialect === 'postgres' ? 'Supabase Postgres' : 'SQLite'} starting on http://localhost:${port}`
  );
  console.log(`ML-DSA-65 Public Key: ${store.keys.mldsa.publicKeyHex.slice(0, 32)}...`);
  console.log(`Hybrid X25519+ML-KEM-768 ready for in-transit watchlists.`);

  serve({ fetch: app.fetch, port });

  // Watchtower background poller: checks every verified subscription across all workspaces.
  // Default every 30 minutes; set WATCHTOWER_INTERVAL_MINS=0 to disable.
  const rawInterval = process.env.WATCHTOWER_INTERVAL_MINS;
  const watchIntervalMins =
    rawInterval === undefined || rawInterval === '' ? 30 : Number(rawInterval);
  if (watchIntervalMins > 0) {
    startWatchtowerScheduler(store, watchIntervalMins);
    const provider = activeEmailProvider();
    console.log(
      `Watchtower enabled: every ${watchIntervalMins} min. Email: ${
        provider === 'resend'
          ? 'Resend (HTTPS)'
          : provider === 'brevo'
          ? 'Brevo (HTTPS)'
          : provider === 'smtp'
          ? `SMTP (${process.env.SMTP_HOST || 'smtp.gmail.com'})`
          : 'console log (set RESEND_API_KEY, BREVO_API_KEY, or SMTP_USER+SMTP_PASS)'
      }. Links point to ${publicBaseUrl()}.`
    );
  } else {
    console.log('Watchtower disabled (WATCHTOWER_INTERVAL_MINS=0).');
  }
}

main().catch((err) => {
  console.error('Fatal startup error:', err);
  process.exit(1);
});
