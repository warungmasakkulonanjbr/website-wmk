
import "@supabase/functions-js/edge-runtime.d.ts";
import { withSupabase } from "@supabase/server";

const ALLOWED_HOSTNAME =
  "website-wmk.warungmasakkulonanjbr.workers.dev";

function json(data: Record<string, unknown>, status = 200) {
  return Response.json(data, { status });
}

export default {
  fetch: withSupabase(
    { auth: "publishable" },
    async (req, ctx) => {
      let createdUserId: string | null = null;

      try {
        if (req.method !== "POST") {
          return json({ error: "Method tidak diizinkan." }, 405);
        }

        const body = await req.json();

        const fullName = String(body.fullName ?? "").trim();
        const phoneLocal = String(body.phoneLocal ?? "").trim();
        const password = String(body.password ?? "");
        const turnstileToken = String(body.turnstileToken ?? "");

        // 1. Validasi data pelanggan
        if (fullName.length < 2 || fullName.length > 100) {
          return json({
            error: "Nama harus terdiri dari 2–100 karakter.",
          }, 400);
        }

        if (!/^08[0-9]{8,12}$/.test(phoneLocal)) {
          return json({
            error: "Format WhatsApp harus diawali 08.",
          }, 400);
        }

        if (password.length < 8 || password.length > 128) {
          return json({
            error: "Password harus terdiri dari 8–128 karakter.",
          }, 400);
        }

        if (!turnstileToken || turnstileToken.length > 2048) {
          return json({
            error: "Verifikasi keamanan wajib dilakukan.",
          }, 400);
        }

        // 2. Verifikasi Cloudflare Turnstile
        const turnstileSecret = Deno.env.get(
          "CLOUDFLARE_TURNSTILE_SECRET"
        );

        if (!turnstileSecret) {
          return json({
            error: "Konfigurasi keamanan server belum tersedia.",
          }, 500);
        }

        const verifyBody = new URLSearchParams({
          secret: turnstileSecret,
          response: turnstileToken,
        });

        const verifyResponse = await fetch(
          "https://challenges.cloudflare.com/turnstile/v0/siteverify",
          {
            method: "POST",
            headers: {
              "Content-Type": "application/x-www-form-urlencoded",
            },
            body: verifyBody,
          }
        );

        if (!verifyResponse.ok) {
          return json({
            error: "Verifikasi keamanan gagal. Coba lagi.",
          }, 502);
        }

        const verification = await verifyResponse.json();

        if (
          verification.success !== true ||
          verification.hostname !== ALLOWED_HOSTNAME
        ) {
          return json({
            error: "Verifikasi keamanan tidak valid. Silakan coba lagi.",
          }, 403);
        }

        // 3. Normalisasi nomor WhatsApp
        const whatsappE164 = "+62" + phoneLocal.substring(1);

        // 4. Periksa nomor WhatsApp yang sudah terdaftar
        const { data: existingAccount, error: existingAccountError } =
          await ctx.supabaseAdmin
            .from("account_login_map")
            .select("user_id")
            .eq("whatsapp_e164", whatsappE164)
            .maybeSingle();

        if (existingAccountError) {
          console.error(
            "WMK REGISTRATION ACCOUNT LOOKUP ERROR:",
            existingAccountError.message
          );

          return json({
            error: "Pendaftaran gagal diperiksa. Silakan coba kembali.",
          }, 500);
        }

        if (existingAccount) {
          return json({
            error: "Nomor WhatsApp sudah terdaftar. Silakan login.",
          }, 409);
        }

        // 5. Email internal pelanggan
        const authEmail =
          `member-${phoneLocal.substring(1)}@members.wmk.invalid`;

        // 6. Buat akun Supabase Auth
        const { data: authData, error: authError } =
          await ctx.supabaseAdmin.auth.admin.createUser({
            email: authEmail,
            password,
            email_confirm: true,
            user_metadata: {
              full_name: fullName,
              phone_local: phoneLocal,
            },
          });

        if (authError || !authData.user) {
          console.error(
            "WMK CREATE USER ERROR:",
            authError?.message
          );

          return json({
            error: "Pendaftaran tidak dapat diproses. Periksa data atau hubungi admin WMK.",
          }, 400);
        }

        createdUserId = authData.user.id;

        // 7. Simpan profil pelanggan
        const { error: profileError } = await ctx.supabaseAdmin
          .from("profiles")
          .insert({
            id: createdUserId,
            full_name: fullName,
            whatsapp_number: phoneLocal,
          });

        if (profileError) throw profileError;

        // 8. Simpan pemetaan nomor WhatsApp
        const { error: mapError } = await ctx.supabaseAdmin
          .from("account_login_map")
          .insert({
            user_id: createdUserId,
            whatsapp_e164: whatsappE164,
            auth_email: authEmail,
          });

        if (mapError) throw mapError;

        // 9. Buat membership
        const { error: membershipError } = await ctx.supabaseAdmin
          .from("memberships")
          .insert({
            user_id: createdUserId,
          });

        if (membershipError) throw membershipError;

        // 10. Buat sesi login otomatis
        const { data: loginData, error: loginError } =
          await ctx.supabase.auth.signInWithPassword({
            email: authEmail,
            password,
          });

        if (loginError || !loginData.session) {
          throw new Error("Sesi login gagal dibuat.");
        }

        const session = loginData.session;

        return json({
          success: true,
          message: "Pendaftaran Membership WMK berhasil.",
          session: {
            access_token: session.access_token,
            refresh_token: session.refresh_token,
            expires_in: session.expires_in,
            expires_at: session.expires_at,
            token_type: session.token_type,
          },
        });

      } catch (error) {
        // 11. Bersihkan akun dan data terkait jika proses gagal
        if (createdUserId) {
          const { error: cleanupError } =
            await ctx.supabaseAdmin.auth.admin.deleteUser(
              createdUserId
            );

          if (cleanupError) {
            console.error(
              "WMK REGISTRATION CLEANUP ERROR:",
              cleanupError.message
            );
          }
        }

        console.error("WMK REGISTRATION ERROR:", error);

        const dbError = error as { code?: string };

        if (dbError?.code === "23505") {
          return json({
            error: "Nomor WhatsApp sudah terdaftar. Silakan login.",
          }, 409);
        }

        return json({
          error: "Pendaftaran gagal diproses. Silakan coba kembali.",
        }, 500);
      }
    }
  ),
};
