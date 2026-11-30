import { createHash, timingSafeEqual } from "node:crypto"

// Verifies the control panel password against the CONTROL_PANEL_PASSWORD
// environment variable set in Netlify (Project configuration > Environment variables).
// To change the password: update that variable in Netlify, then redeploy.

const digest = (value: string) => createHash("sha256").update(value, "utf8").digest()

export default async (req: Request) => {
  const expected = (Netlify.env.get("CONTROL_PANEL_PASSWORD") || "").trim()
  if (!expected) {
    return Response.json(
      { ok: false, error: "not_configured" },
      { status: 500, headers: { "Cache-Control": "no-store" } },
    )
  }

  let password = ""
  try {
    const body = await req.json()
    if (body && typeof body.password === "string") password = body.password.trim()
  } catch {
    // Malformed body: treated as a wrong password.
  }

  // Compare fixed-length digests so the check takes the same time for any input.
  const ok = password.length > 0 && timingSafeEqual(digest(password), digest(expected))

  return Response.json({ ok }, { status: ok ? 200 : 401, headers: { "Cache-Control": "no-store" } })
}

export const config = {
  path: "/api/control-panel-login",
  method: "POST",
  rateLimit: { action: "rate_limit", aggregateBy: ["ip", "domain"], windowSize: 60, windowLimit: 10 },
}
