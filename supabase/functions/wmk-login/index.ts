
import "@supabase/functions-js/edge-runtime.d.ts";
import { withSupabase } from "@supabase/server";

function json(data: Record<string, unknown>, status = 200) {
  return Response.json(data, { status });
}

export default {
  fetch: withSupabase(
    { auth: "publishable" },
    async (req, ctx) => {
      try {
        if (req.method !== "POST") {
          return json({ error: "Method tidak diizinkan." }, 405);
        }

        const body = await req.json();

        const phoneLocal = String(body.phoneLocal ?? "").trim();
        const password = String(body.password ?? "");

 if (!/^08[0-9]{8,12}$/.test(phoneLocal)) {
  console.error("WMK PHONE VALIDATION ERROR:", {
    phoneLength: phoneLocal.length,
    startsWith08: phoneLocal.startsWith("08"),
  });

  return json({
    error: "Format nomor WhatsApp tidak valid.",
  }, 400);
}

      if (!password || password.length > 128) {
  console.error("WMK LOGIN VALIDATION ERROR:", {
    passwordPresent: password.length > 0,
    passwordLength: password.length,
  });

  return json({
    error: "Nomor WhatsApp atau password salah.",
  }, 401);
}

        const whatsappE164 = "+62" + phoneLocal.substring(1);

        // Cari email internal berdasarkan nomor WhatsApp.
        const { data: account, error: accountError } =
          await ctx.supabaseAdmin
            .from("account_login_map")
            .select("auth_email")
            .eq("whatsapp_e164", whatsappE164)
            .maybeSingle();

      if (accountError || !account) {
  console.error("WMK ACCOUNT LOOKUP ERROR:", accountError?.message || "Mapping tidak ditemukan");

  return json({
    error: "Nomor WhatsApp atau password salah.",
  }, 401);
}

        // Login menggunakan email internal dan password.
        const { data: loginData, error: loginError } =
          await ctx.supabase.auth.signInWithPassword({
            email: account.auth_email,
            password,
          });

   if (loginError || !loginData.session) {
  console.error("WMK AUTH LOGIN ERROR:", {
    message: loginError?.message,
    status: loginError?.status,
    code: loginError?.code,
  });

  return json({
    error: "Nomor WhatsApp atau password salah.",
  }, 401);
}

        const session = loginData.session;

        return json({
          success: true,
          message: "Login Membership WMK berhasil.",
          session: {
            access_token: session.access_token,
            refresh_token: session.refresh_token,
            expires_in: session.expires_in,
            expires_at: session.expires_at,
            token_type: session.token_type,
          },
        });

      } catch (error) {
        console.error("WMK login error:", error);

        return json({
          error: "Login gagal diproses. Silakan coba kembali.",
        }, 500);
      }
    }
  ),
};
