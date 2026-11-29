// Deploy: supabase functions deploy payments --no-verify-jwt
// Secrets: supabase secrets set RAZORPAY_KEY_ID=... RAZORPAY_KEY_SECRET=... RAZORPAY_WEBHOOK_SECRET=...
// Razorpay dashboard > Webhooks: URL <project>/functions/v1/payments/webhook, events payment.captured, order.paid, payment.failed
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.4";
const sb = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
const KEY = Deno.env.get("RAZORPAY_KEY_ID")!, SECRET = Deno.env.get("RAZORPAY_KEY_SECRET")!, WH = Deno.env.get("RAZORPAY_WEBHOOK_SECRET")!;
const cors = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "authorization, apikey, content-type", "Access-Control-Allow-Methods": "POST, OPTIONS" };
const out = (b: unknown, s = 200) => new Response(JSON.stringify(b), { status: s, headers: { ...cors, "Content-Type": "application/json" } });
const hmac = async (key: string, msg: string) => {
  const k = await crypto.subtle.importKey("raw", new TextEncoder().encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return [...new Uint8Array(await crypto.subtle.sign("HMAC", k, new TextEncoder().encode(msg)))].map(x => x.toString(16).padStart(2, "0")).join("");
};
const same = (a: string, b: string) => a.length === b.length && [...a].reduce((r, c, i) => r | (c.charCodeAt(0) ^ b.charCodeAt(i)), 0) === 0;

Deno.serve(async req => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  const route = new URL(req.url).pathname.split("/").pop();
  try {
    if (route === "webhook") {                                   // Razorpay -> us (covers users who close the tab after paying)
      const raw = await req.text();
      if (!same(await hmac(WH, raw), req.headers.get("x-razorpay-signature") ?? "")) return out({ error: "bad signature" }, 400);
      const ev = JSON.parse(raw), pay = ev.payload?.payment?.entity;
      if (pay && (ev.event === "payment.captured" || ev.event === "order.paid")) await sb.rpc("apply_payment", { p_order: pay.order_id, p_payment: pay.id });
      if (pay && ev.event === "payment.failed") await sb.from("payments").update({ status: "failed" }).eq("razorpay_order_id", pay.order_id).eq("status", "created");
      return out({ ok: true });
    }
    const { data: { user } } = await sb.auth.getUser((req.headers.get("authorization") ?? "").replace("Bearer ", ""));
    if (!user) return out({ error: "Please log in again." }, 401);
    const body = await req.json();

    if (route === "create-order") {
      const { data: b } = await sb.from("bookings").select("*").eq("id", body.booking_id).eq("user_id", user.id).single();
      if (!b) return out({ error: "Booking not found." }, 404);
      const total = b.price_per_person * b.passengers; let amount: number;   // amounts are computed here, never trusted from the browser
      if (body.kind === "advance") {
        if (b.status !== "pending_advance" || b.paid_amount > 0) return out({ error: "The advance for this booking is already paid." }, 409);
        amount = b.advance_per_person * b.passengers;
      } else if (body.kind === "balance") {
        if (b.status !== "advance_received") return out({ error: "Balance can be paid only after the advance is received." }, 409);
        if (new Date(b.payment_deadline + "T23:59:59+05:30") < new Date()) return out({ error: "The payment deadline has passed. Please contact us." }, 409);
        amount = total - b.paid_amount;
      } else return out({ error: "Bad request." }, 400);
      const { data: old } = await sb.from("payments").select("razorpay_order_id").eq("booking_id", b.id).eq("kind", body.kind).eq("status", "created").eq("amount", amount).limit(1);
      if (old?.length) return out({ order_id: old[0].razorpay_order_id, amount, key_id: KEY });   // reuse an unpaid order: no duplicate charges
      const r = await fetch("https://api.razorpay.com/v1/orders", { method: "POST", headers: { "Content-Type": "application/json", Authorization: "Basic " + btoa(KEY + ":" + SECRET) },
        body: JSON.stringify({ amount: amount * 100, currency: "INR", receipt: `${b.reference}-${body.kind}`.slice(0, 40), notes: { booking: b.reference, kind: body.kind } }) });
      const o = await r.json(); if (!r.ok) return out({ error: "Could not start payment. Try again." }, 502);
      await sb.from("payments").insert({ booking_id: b.id, kind: body.kind, amount, razorpay_order_id: o.id });
      return out({ order_id: o.id, amount, key_id: KEY });
    }
    if (route === "verify") {                                    // browser -> us, right after checkout succeeds
      if (!same(await hmac(SECRET, body.razorpay_order_id + "|" + body.razorpay_payment_id), body.razorpay_signature ?? "")) return out({ error: "Payment could not be verified." }, 400);
      await sb.rpc("apply_payment", { p_order: body.razorpay_order_id, p_payment: body.razorpay_payment_id });
      return out({ ok: true });
    }
    return out({ error: "Not found" }, 404);
  } catch (_) { return out({ error: "Something went wrong." }, 500); }
});
