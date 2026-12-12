import crypto from 'crypto';
import admin from 'firebase-admin';

function getDb() {
  if (!admin.apps.length) {
    const rawJson = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
    if (!rawJson) {
      throw new Error('Missing FIREBASE_SERVICE_ACCOUNT_JSON env var');
    }
    const serviceAccount = JSON.parse(rawJson);
    admin.initializeApp({
      credential: admin.credential.cert(serviceAccount)
    });
  }
  return admin.firestore();
}

async function readRawBody(req) {
  if (req.body && typeof req.body === 'object') {
    return JSON.stringify(req.body);
  }
  if (typeof req.body === 'string') {
    return req.body;
  }
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
}

function isValidSignature(rawBody, signatureHeader, secret) {
  if (!secret || !signatureHeader) return true;
  try {
    const expected = crypto
      .createHmac('sha256', secret)
      .update(rawBody)
      .digest('hex');
    const cleanSig = String(signatureHeader).replace(/^sha256=/i, '').trim();
    const a = Buffer.from(expected, 'utf8');
    const b = Buffer.from(cleanSig, 'utf8');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch (_) {
    return false;
  }
}

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  try {
    const rawBody = await readRawBody(req);
    const sigHeader = req.headers['x-signature'] || req.headers['x-sunpay-signature'];
    const apiSecret = process.env.SUNPAY_API_SECRET;

    if (!isValidSignature(rawBody, sigHeader, apiSecret)) {
      return res.status(401).json({ error: 'Invalid webhook signature' });
    }

    const payload = rawBody ? JSON.parse(rawBody) : (req.body || {});
    const data = payload.data && typeof payload.data === 'object' ? payload.data : payload;

    const orderId = String(
      data.order_id || data.orderId || data.txn_id || data.transaction_id || ''
    ).trim();

    const rawStatus = String(
      data.status || data.payment_status || data.state || ''
    ).trim().toUpperCase();

    const isSuccess = ['SUCCESS', 'PAID', 'COMPLETED', 'CAPTURED', 'SETTLED'].includes(rawStatus);
    const isFailed = ['FAILED', 'CANCELLED', 'EXPIRED', 'REJECTED'].includes(rawStatus);

    if (!orderId) {
      return res.status(400).json({ error: 'Missing order_id in webhook payload' });
    }

    const db = getDb();
    const depRef = db.collection('deposits').doc(orderId);

    const result = await db.runTransaction(async (tx) => {
      const depSnap = await tx.get(depRef);
      if (!depSnap.exists) {
        return { ok: false, statusCode: 404, error: 'Deposit order not found' };
      }

      const dep = depSnap.data() || {};
      const currentStatus = String(dep.status || '').toUpperCase();

      if (currentStatus === 'SUCCESS' || currentStatus === 'PAID') {
        return { ok: true, statusCode: 200, alreadyProcessed: true, orderId };
      }

      if (!isSuccess) {
        if (isFailed) {
          tx.update(depRef, {
            status: rawStatus || 'FAILED',
            webhook_payload: data,
            updated_at: admin.firestore.FieldValue.serverTimestamp()
          });
        }
        return { ok: true, statusCode: 200, ignoredStatus: rawStatus || 'PENDING' };
      }

      const paidAmount = Number(data.amount ?? dep.amount ?? 0);
      if (!paidAmount || paidAmount <= 0) {
        return { ok: false, statusCode: 400, error: 'Invalid deposit amount' };
      }

      const customerId = String(dep.customer_id || data.customer_id || '').trim();
      if (!customerId) {
        return { ok: false, statusCode: 400, error: 'Missing customer_id on deposit' };
      }

      const custRef = db.collection('customers').doc(customerId);
      const custSnap = await tx.get(custRef);

      tx.update(depRef, {
        status: 'SUCCESS',
        amount: paidAmount,
        webhook_payload: data,
        paid_at: admin.firestore.FieldValue.serverTimestamp(),
        updated_at: admin.firestore.FieldValue.serverTimestamp()
      });

      if (custSnap.exists) {
        const cust = custSnap.data() || {};
        const nextRecharge = Number(cust.recharge_balance || 0) + paidAmount;
        const shouldUnlockVip = Boolean(cust.pending_vip_unlock) && nextRecharge >= 800;
        const nextRechargeAfterVip = shouldUnlockVip ? nextRecharge - 800 : nextRecharge;

        const ledgerEntry = {
          id: orderId,
          title: shouldUnlockVip
            ? `SunPay Recharge (+₹${paidAmount.toLocaleString('en-IN')}) & VIP Pass Unlocked (-₹800)`
            : `SunPay Recharge (+₹${paidAmount.toLocaleString('en-IN')})`,
          category: 'recharge',
          amount: paidAmount,
          type: 'RECHARGE',
          date: new Date().toLocaleString('en-IN', {
            day: '2-digit',
            month: 'short',
            hour: '2-digit',
            minute: '2-digit'
          })
        };

        const nextLedger = [ledgerEntry, ...(Array.isArray(cust.ledger) ? cust.ledger : [])].slice(0, 100);

        tx.update(custRef, {
          recharge_balance: nextRechargeAfterVip,
          ...(shouldUnlockVip
            ? {
                has_vip_pass: true,
                vip_level: Math.max(Number(cust.vip_level || 0), 1),
                pending_vip_unlock: false
              }
            : {}),
          ledger: nextLedger,
          updated_at: admin.firestore.FieldValue.serverTimestamp()
        });
      }

      return { ok: true, statusCode: 200, orderId, credited: paidAmount };
    });

    return res.status(result.statusCode || 200).json(result);
  } catch (err) {
    return res.status(500).json({
      error: err.message || 'Internal server error in sunpay-webhook'
    });
  }
}