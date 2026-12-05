# Set up "Sign on Their Phone"

This lets your clients sign their **client agreement** or **Event Agreement** on their own phone. Model releases and property releases are still signed in person.

You set this up once. It's free, and it takes about 5 minutes.

**You'll need:**

- Kallos One on your iPhone or iPad
- A free **Cloudflare** account. You can make one during step 2.
- A free **GitHub** account. Cloudflare keeps your own copy of the code there, and you can make one during step 2 as well.

---

## The 5 steps

### 1. Copy your Connection Key

In Kallos One, go to **Settings › Security & Signing › Sign on Their Phone**. This is the address and key for your whole studio. (A second brand with its own address is set up further down that screen, under **Two brands, two addresses**; see below.)

- If you don't have a key yet, tap **Make a Connection Key**.
- Tap **Copy Connection Key**.

The key works like a password between your app and your signing address. Don't share it with anyone.

### 2. Open the Cloudflare setup page

On the same screen, tap **Set Up on Cloudflare**. This opens Cloudflare's "Deploy to Cloudflare" page.

- If you don't have a Cloudflare account, tap **Sign up** and follow the steps. It's free.
- If Cloudflare asks to connect **GitHub**, allow it, or make a free GitHub account when asked.

### 3. Paste the key and deploy

On the deploy page:

- **Project or Worker name:** leave it as **kallos-sign**, or choose your own name.
- **SIGN_KEY:** paste the Connection Key you copied in step 1. Paste it exactly, with no spaces before or after.
- **SIGNING:** leave it as it is. This is where Cloudflare keeps signing requests while they wait.
- Click **Create and Deploy** (sometimes labelled **Deploy**). Wait about a minute until it shows that it's finished.

### 4. Copy your address into Kallos One

Cloudflare shows your new address. It looks like this:

`https://kallos-sign.yourname.workers.dev`

- Copy it.
- In Kallos One › **Sign on Their Phone**, paste it into **Signing address**.
- Tap **Test Connection**.

| What you see | What it means |
|---|---|
| **Connected** | You're done. |
| **Found, but the key doesn't match** | Step 3 used a different key. In Cloudflare go to **Workers & Pages ›** your worker **› Settings › Variables and Secrets ›** `SIGN_KEY` **› Edit**, paste the key again and click **Deploy**. |
| **Can't find the signing address** | Check the address for typos. Wait a minute, then try again. |
| **Your device clock is off** | Turn on **Settings › General › Date & Time › Set Automatically** on your iPhone or iPad. |

### 5. Optional: use your own web address

You can use an address on your own website instead of `…workers.dev`, for example `sign.mystudio.com`.

1. In Cloudflare, go to **Workers & Pages ›** your worker **› Settings › Domains & Routes › Add › Custom Domain**.
2. Type `sign.` followed by your website's address, for example `sign.mystudio.com`, then click **Add Domain**.
   - If your website's address is already managed in this Cloudflare account, nothing else is needed. It's ready in a few minutes.
   - If it's managed somewhere else, add your website to Cloudflare first (**Add a domain** on the Cloudflare home page) and follow its steps.
3. In Kallos One, change **Signing address** to `https://sign.mystudio.com` and tap **Test Connection** again.

Links you've already sent keep working only on the address they were sent from. Each link works only on the address that made it.

#### Optional: lock it to your own address

After step 5 works, you can make the worker answer **only** on your own address:

1. Go to **Workers & Pages ›** your worker **› Settings › Variables and Secrets › Add**.
2. Choose **Type: Text**. For **Variable name**, type `ALLOWED_HOSTS`. For **Value**, type your address without `https://`, for example `sign.mystudio.com`. To allow more than one address, separate them with commas.
3. Click **Deploy**.

Now the `…workers.dev` address shows "not found". If you leave `ALLOWED_HOSTS` empty or remove it, the worker answers on any address it's reached on.

---

## Two brands, two addresses

If you run two businesses, each with its own website, give each one its own worker, key and address. For example, `sign.ahmadjunaid.com` and `sign.tasveerkash.com`.

1. In Kallos One, go to **Settings › Security & Signing › Sign on Their Phone**, tap the **second** business under **Two brands, two addresses**, turn on **Its own address and key** and tap **Make a Connection Key**, then **Copy Connection Key**.
2. Open the **Set Up on Cloudflare** link again. This time, give the worker a **different name**, for example `kallos-sign-tasveer`, then paste the key and deploy.
3. Paste the second worker's address into the second business, tap **Test Connection**, then add that business's own address (step 5).

Each worker has its own storage, so the two brands never see each other's requests.

---

## If the "Deploy to Cloudflare" button doesn't work: set it up by hand

1. Go to **dash.cloudflare.com** and sign in.
2. **Make the storage:** go to **Storage & Databases › KV › Create**, name it `kallos-signing`, then click **Add**.
3. **Make the worker:** go to **Workers & Pages › Create › Create Worker** (it may say **Start with Hello World!**). Name it `kallos-sign`, then click **Deploy**.
4. **Paste the code:** click **Edit code**. Delete everything in the editor, then paste the whole contents of `worker.js` from this folder. Click **Deploy**.
5. **Connect the storage:** go to the worker **› Settings › Bindings › Add › KV namespace**.
   - **Variable name:** `SIGNING` (capital letters, exactly like this)
   - **KV namespace:** `kallos-signing`
   - Click **Add Binding** (or **Deploy**).
6. **Add the key:** go to the worker **› Settings › Variables and Secrets › Add**.
   - **Type:** **Secret**
   - **Variable name:** `SIGN_KEY`
   - **Value:** paste your Connection Key
   - Click **Deploy**.
7. Copy the worker's address. It's shown on the worker's page, for example `https://kallos-sign.yourname.workers.dev`. Then continue from **step 4** above.

---

## Good to know

- **Cost:** Cloudflare's free plan is enough for a photography studio. Its storage (KV) allows **1,000 writes a day** on the free plan. Each agreement uses only a handful (sending it, opening it with the code, each wrong code, signing it, collecting it), so a normal studio never comes near that. Trying the page with made-up links or wrong codes doesn't use writes: a link that doesn't exist is only looked up.
- **Privacy:** the agreement is locked on your device before it's sent, so the storage on Cloudflare can't read it; the key is only in the link. An unsigned request is deleted when its link expires (7 days by default, 14 at most). After a client signs, the locked signature waits up to 30 days for your app, then is deleted; it's deleted as soon as your app collects it. The client's IP address and country are recorded with the signature and printed in the signed PDF's audit line. To slow down repeated tries, the worker counts page visits per IP address for at most 2 minutes, never in its storage.
- **Keep your account safe:** the signing page is the code in your own Cloudflare account. Whoever can sign in to that account (or to the GitHub copy it deploys from) could change the page, so turn on **two-step sign-in** for both, and keep your Connection Key private.
- **About the code:** after 3 wrong codes a link stops working. Someone sending many guesses at exactly the same moment could get a few more than 3 tries before the count catches up (the storage takes a moment to agree with itself), but with a million possible codes that doesn't help them. The real protection is the key in the link: without the full link, the agreement can't be opened, even with the right code.
- **Updating the code later:** if you used the button, Cloudflare made a copy of the code in your GitHub account. Replace `worker.js` there and Cloudflare redeploys it automatically. If you set it up by hand, paste the new `worker.js` again (step 4 of the manual setup).
- **Checking it's running:** open `https://<your address>/api/health` in a browser. It should show `{"ok":true,"v":1,"ready":true,"confirms":true,"langHint":true}`. If `ready` is `false`, the key or the storage isn't connected. If `confirms` or `langHint` is missing, your copy is older than the app: update it (Kallos One 79 adds `langHint`, so the code screen shows Urdu only for agreements in Urdu).
