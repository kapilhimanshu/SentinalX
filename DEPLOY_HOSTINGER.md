# Deploying SentinalX (+ Assistant "X") to Hostinger, iOS & Android

SentinalX is engineered as a **single self-contained Node.js full-stack application** (Express API + Security Engines + SQLite WASM persistent store + built React PWA frontend). It deploys cleanly on **Hostinger Node.js Web Hosting** OR **Hostinger VPS (Ubuntu / Docker / PM2)**, and compiles to native **iOS** and **Android** handsets via Capacitor.

---

## 1. Generate Production Cryptographic Secrets

Before deploying, copy `.env.example` to `.env` and generate three unique 64-character hex secrets:

```bash
node -e "console.log('JWT_ACCESS_SECRET=' + require('crypto').randomBytes(32).toString('hex'))"
node -e "console.log('JWT_REFRESH_SECRET=' + require('crypto').randomBytes(32).toString('hex'))"
node -e "console.log('VAULT_MASTER_KEY=' + require('crypto').randomBytes(32).toString('hex'))"
```

Configure Razorpay Live/Test keys in `.env`:
```env
RAZORPAY_KEY_ID=rzp_live_xxxxxxxxxxxxx
RAZORPAY_KEY_SECRET=xxxxxxxxxxxxxxxxxxxxxx
RAZORPAY_WEBHOOK_SECRET=your_webhook_secret
LICENSE_PRICE_USD=2.00
USD_TO_INR_RATE=84.50
```

> **Pricing Guarantee**: Server-side calculation is locked to **\$2.00 USD equivalent per license**, with **no minimum/maximum user bar and zero volume discounts** for more or fewer users.

---

## 2. Option A — Deploy on Hostinger Node.js Web Hosting (hPanel)

1. Push this repository to GitHub (or zip and upload to hPanel).
2. In **Hostinger hPanel → Websites → Add Website → Node.js Apps**:
   - **Repository / Root**: Select your repo or uploaded folder.
   - **Node.js Version**: `20.x` or `22.x` (supports `>=18.0.0`).
   - **Build Command**: `npm install && npm run build`
   - **Start Command**: `npm start` (runs `node server/index.js` listening on `process.env.PORT`).
3. Add all variables from `.env` in **hPanel → Environment Variables**.
4. Enable **Free Hostinger SSL (Let's Encrypt)** on your domain.
5. Verify live health at `https://app.yourdomain.com/api/health`.

---

## 3. Option B — Deploy on Hostinger VPS (Docker — Recommended for Scale)

SSH into your Hostinger KVM VPS (Ubuntu 22.04/24.04):

```bash
git clone <your-repo-url> sentinalx
cd sentinalx
cp .env.example .env
nano .env   # Paste your generated secrets & Razorpay keys

docker compose up -d --build
```

Attach Nginx + Let's Encrypt SSL using the included `nginx.conf`:
```bash
sudo cp nginx.conf /etc/nginx/sites-available/sentinalx
sudo ln -s /etc/nginx/sites-available/sentinalx /etc/nginx/sites-enabled/
sudo certbot --nginx -d app.yourdomain.com
sudo nginx -t && sudo systemctl reload nginx
```

Or run directly with PM2 (without Docker):
```bash
npm ci
npm run build
pm2 start ecosystem.config.cjs
pm2 save
```

---

## 4. Configure Razorpay Webhooks

1. Log in to [Razorpay Dashboard → Webhooks](https://dashboard.razorpay.com/app/webhooks).
2. Add Webhook URL: `https://app.yourdomain.com/api/billing/webhook`
3. Set Secret equal to `RAZORPAY_WEBHOOK_SECRET` in your `.env`.
4. Subscribe to events: `payment.captured` and `order.paid`.

---

## 5. Ship to iOS & Android Handsets (PWA + Native App Store / Play Store)

### Instant Zero-Store Install (PWA)
Customers visiting `https://app.yourdomain.com` on Safari (iOS) or Chrome (Android) can tap **"Add to Home Screen"** immediately — including Android Share Target integration to share suspicious messages straight to Assistant "X".

### Native iOS (`.ipa`) & Android (`.apk` / `.aab`) via Capacitor
1. Update `capacitor.config.ts` → uncomment `server.url: 'https://app.yourdomain.com'` (or set `VITE_API_BASE_URL=https://app.yourdomain.com` before `npm run build`).
2. Add native platforms:
   ```bash
   npm install @capacitor/ios @capacitor/android
   npm run build
   npx cap add ios
   npx cap add android
   npx cap sync
   ```
3. Open native projects to sign and publish:
   - **Android Studio**: `npx cap open android` → Build Signed Bundle (`.aab`) for Google Play.
   - **Xcode (macOS)**: `npx cap open ios` → Archive & Upload to App Store Connect.

---

## 6. Browser Extension (Chrome / Edge / Brave) & Endpoint/MCP Agents

- **Chrome Extension**: Open `chrome://extensions` → Enable **Developer Mode** → **Load Unpacked** → select `browser-extension/`.
- **Endpoint Sensor CLI**: `SENTINALX_API_URL=https://app.yourdomain.com SENTINALX_TOKEN=<jwt> npm run agent:sensor`
- **Live MCP Security Proxy**: `SENTINALX_API_URL=https://app.yourdomain.com SENTINALX_TOKEN=<jwt> npm run agent:mcp-proxy`
