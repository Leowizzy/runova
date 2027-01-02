import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function respond(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

Deno.serve(async (request) => {
  if (request.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (request.method !== "POST") return respond({ error: "Método não permitido." }, 405);

  const authorization = request.headers.get("Authorization");
  if (!authorization?.startsWith("Bearer ")) return respond({ error: "Sessão inválida." }, 401);

  const url = Deno.env.get("SUPABASE_URL");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!url || !anonKey || !serviceRoleKey) {
    console.error("Supabase Edge Function environment is incomplete.");
    return respond({ error: "A função para apagar utilizadores não está configurada." }, 500);
  }

  const callerClient = createClient(url, anonKey, {
    auth: { autoRefreshToken: false, persistSession: false },
    global: { headers: { Authorization: authorization } },
  });
  const adminClient = createClient(url, serviceRoleKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });

  try {
    const { data: authData, error: authError } = await callerClient.auth.getUser();
    if (authError || !authData.user) return respond({ error: "Sessão inválida." }, 401);

    const { data: caller, error: callerError } = await adminClient
      .from("runova_members")
      .select("role")
      .eq("user_id", authData.user.id)
      .maybeSingle();
    if (callerError) throw callerError;
    if (caller?.role !== "Administrador") {
      return respond({ error: "Apenas administradores podem apagar utilizadores." }, 403);
    }

    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return respond({ error: "Pedido inválido." }, 400);
    }
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return respond({ error: "Pedido inválido." }, 400);
    }

    const userId = (body as Record<string, unknown>).user_id;
    if (typeof userId !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(userId)) {
      return respond({ error: "Utilizador inválido." }, 400);
    }
    if (userId === authData.user.id) return respond({ error: "Não pode apagar a própria conta." }, 403);

    const { data: member, error: memberError } = await adminClient
      .from("runova_members")
      .select("user_id")
      .eq("user_id", userId)
      .maybeSingle();
    if (memberError) throw memberError;

    if (member) {
      const { error: revokeError } = await callerClient.rpc("manage_runova_member", {
        p_action: "revoke",
        p_user_id: userId,
      });
      if (revokeError) return respond({ error: revokeError.message }, 403);
    }

    const { error: deleteError } = await adminClient.auth.admin.deleteUser(userId);
    if (deleteError && deleteError.status !== 404) {
      console.error("Access revoked but Auth account deletion failed:", deleteError.message);
      return respond({
        error: `O acesso à aplicação foi removido, mas a conta Auth não pôde ser apagada: ${deleteError.message}`,
      }, 502);
    }

    return respond({ deleted_user_id: userId });
  } catch (error) {
    console.error("delete-system-user failed:", error instanceof Error ? error.message : error);
    return respond({ error: error instanceof Error ? error.message : "Erro interno ao apagar utilizador." }, 500);
  }
});
