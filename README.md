# Faidrop

Faidrop is an offline-only parcel-delivery website for Northern Samar. It runs on one computer, saves its database and uploaded files locally, and is not published to the internet. The website supports Cash on Delivery only; no online payment is taken.

## Run offline

Install Node.js 20 or newer. Dependencies must be installed before disconnecting from the internet. If `node_modules` is already present, skip `npm ci`; otherwise run it once while online.

Open PowerShell in the project folder:

```powershell
Set-Location C:\Users\User\Downloads\faidrop-main\faidrop-main
$securePassword = Read-Host "Set a private admin password (12-128 characters)" -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
try {
  $env:FAIDROP_ADMIN_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
} finally {
  [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}
npm run start:demo
```

Open `http://127.0.0.1:4173`. The server binds to this computer only. Do not open `index.html` directly or use Live Server; the local Node server provides the website and its API.

The app uses an embedded PostgreSQL-compatible database stored in `data\database`; no PostgreSQL installation, database account, `DATABASE_URL`, or Wi-Fi is needed at runtime. Rider documents and delivery photos are stored locally under `data\rider-documents` and `data\delivery-proofs`. Back up the `data` folder to preserve local records.

Demo sign-ins:

| Role | Login name | Password |
| --- | --- | --- |
| Customer | `customer@faidrop.test` | `FaidropDemo123!` |
| Seller | `seller` | `FaidropDemo123!` |
| Rider | `rider` | `FaidropDemo123!` |
| Admin | `admin` | The password set with `FAIDROP_ADMIN_PASSWORD` |

The demo password is for local testing only. Use a private admin password and do not share it. The customer, seller, and rider demo accounts share the default demo password.

## Offline behavior

- Accounts, bookings, tracking updates, rider applications, and delivery proof remain on this computer.
- Email, SMS, and email-based password resets are disabled. Approved riders can activate an account locally with their application email and reference; the admin can reset an activated rider's password.
- Fonts use built-in system fallbacks; no external font or CDN is loaded.
- The site is accessible only at `127.0.0.1` on this computer. Other devices cannot connect, and there is no cloud synchronization.
- The app does not support production or hosted deployment.

## Implemented flows

- Customer self-registration and customer/seller/rider sign-in use local accounts, scrypt password hashes, and server-side sessions.
- Rider applications require an ID, driver's license, and vehicle OR/CR upload (PDF/JPG/JPEG/PNG, up to 5 MB each). Admin review and private document downloads require admin sign-in.
- After admin approval, applicants can activate a rider login at Rider Login using the same email and `RA-...` reference shown after submitting their application. They then sign in with that email and the password they chose.
- Admins can reset passwords for activated rider accounts from the admin profile page.
- Sellers create shipments with recipient details and can optionally assign a rider available in the delivery municipality. Riders with an active assigned shipment are excluded; the selected rider can accept the pickup from their dashboard. Unassigned shipments remain open for any rider to accept.
- Booking, pricing, shipment history, and tracking status are stored locally. Payment is Cash on Delivery only.
- Riders can accept available pickups and update shipment status through the rider dashboard. Delivery requires a private delivery photo. The dashboard calculates today's rider earnings at ₱30 per completed delivery, using the Asia/Manila calendar day.
- The legacy `data\rider-applications.json` is imported into the local database on startup if present.

## Known limitations

- Tracking shows recorded status changes; it does not provide live GPS.
- Email verification, email password reset, online payments, customer-to-rider chat, rider ratings, and syncing between computers are not available.
- Account sessions are held in memory and expire after eight hours; users must sign in again after restarting the server.
