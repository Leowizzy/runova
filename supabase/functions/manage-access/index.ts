import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const validPermissions = new Set([
  "dashboard",
  "clientes",
  "creditos",
  "pagamentos",
  "caixa",
  "simulador",
  "relatorios",
  "utilizadores",
  "configuracoes",
  "backup",
]);
const adminPermissions = [...validPermissions];

function respond(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

function parseProfile(input: Record<string, unknown>) {
  const name = typeof input.name === "string" ? input.name.trim() : "";
  const email = typeof input.email === "string" ? input.email.trim().toLowerCase() : "";
  const role = input.role;
  const suppliedPermissions = input.permissions;

  if (!name || name.length > 150) throw new Error("Informe um nome válido.");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Error("Informe um e-mail válido.");
  if (role !== "Administrador" && role !== "Operador") throw new Error("Perfil de acesso inválido.");
  if (!Array.isArray(suppliedPermissions) || suppliedPermissions.some((item) => typeof item !== "string" || !validPermissions.has(item))) {
    throw new Error("A lista de permissões contém valores inválidos.");
  }

  return {
    name,
    email,
    role,
    permissions: role === "Administrador" ? adminPermissions : [...new Set(suppliedPermissions)],
  };
}

Deno.serve(async (request) => {
  if (request.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (request.method !== "POST") return respond({ error: "Método não permitido." }, 405);

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const authorization = request.headers.get("Authorization");
  if (!supabaseUrl || !anonKey || !serviceRoleKey) {
    console.error("Supabase Edge Function environment is incomplete.");
    return respond({ error: "A função de gestão de acessos não está configurada." }, 500);
  }
  if (!authorization?.startsWith("Bearer ")) return respond({ error: "Sessão inválida." }, 401);

  const callerClient = createClient(supabaseUrl, anonKey, {
    auth: { autoRefreshToken: false, persistSession: false },
    global: { headers: { Authorization: authorization } },
  });
  const adminClient = createClient(supabaseUrl, serviceRoleKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });

  try {
    const { data: authData, error: authError } = await callerClient.auth.getUser();
    if (authError || !authData.user) return respond({ error: "Sessão inválida." }, 401);

    const { data: callerProfile, error: profileError } = await adminClient
      .from("runova_members")
      .select("user_id, role")
      .eq("user_id", authData.user.id)
      .maybeSingle();
    if (profileError) throw profileError;
    if (callerProfile?.role !== "Administrador") return respond({ error: "Apenas administradores podem gerir acessos." }, 403);

    const body = await request.json();
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return respond({ error: "Pedido inválido." }, 400);
    }

    if (body.action === "invite") {
      const profile = parseProfile(body);
      const { data: existing, error: existingError } = await adminClient
        .from("runova_members")
        .select("user_id")
        .eq("email", profile.email)
        .maybeSingle();
      if (existingError) throw existingError;
      if (existing) return respond({ error: "Este e-mail já tem acesso." }, 409);

      const { data: invited, error: inviteError } = await adminClient.auth.admin.inviteUserByEmail(
        profile.email,
        { data: { full_name: profile.name } },
      );
      if (inviteError) throw inviteError;
      if (!invited.user) throw new Error("Não foi possível criar a conta no Supabase Auth.");

      const member = {
        user_id: invited.user.id,
        email: profile.email,
        name: profile.name,
        role: profile.role,
        permissions: profile.permissions,
      };
      const { data, error } = await adminClient.from("runova_members").insert(member).select().single();
      if (error) {
        const { error: rollbackError } = await adminClient.auth.admin.deleteUser(invited.user.id);
        if (rollbackError) console.error("Could not roll back invited Auth user:", rollbackError.message);
        throw error;
      }
      return respond({ member: data });
    }

    if (body.action === "update") {
      const userId = typeof body.user_id === "string" ? body.user_id : "";
      if (!userId) return respond({ error: "Utilizador inválido." }, 400);
      const profile = parseProfile(body);
      const { data: target, error: targetError } = await adminClient
        .from("runova_members")
        .select("user_id, email, role")
        .eq("user_id", userId)
        .maybeSingle();
      if (targetError) throw targetError;
      if (!target) return respond({ error: "Utilizador não encontrado." }, 404);
      if (profile.email !== target.email?.toLowerCase()) {
        return respond({ error: "O e-mail deve ser alterado no Supabase Auth antes de actualizar o perfil." }, 400);
      }

      if (target.role === "Administrador" && profile.role !== "Administrador") {
        const { data: admins, error: adminsError } = await adminClient
          .from("runova_members")
          .select("user_id")
          .eq("role", "Administrador");
        if (adminsError) throw adminsError;
        if (admins.length <= 1) return respond({ error: "Não é permitido remover o último administrador." }, 409);
      }

      const { data, error } = await adminClient
        .from("runova_members")
        .update({ name: profile.name, role: profile.role, permissions: profile.permissions })
        .eq("user_id", userId)
        .select()
        .single();
      if (error) throw error;
      return respond({ member: data });
    }

    if (body.action === "revoke") {
      const userId = typeof body.user_id === "string" ? body.user_id : "";
      if (!userId) return respond({ error: "Utilizador inválido." }, 400);
      const { data: target, error: targetError } = await adminClient
        .from("runova_members")
        .select("user_id, role")
        .eq("user_id", userId)
        .maybeSingle();
      if (targetError) throw targetError;
      if (!target) return respond({ error: "Utilizador não encontrado." }, 404);
      if (target.user_id === authData.user.id) return respond({ error: "Não pode revogar o acesso da sua própria conta." }, 409);

      if (target.role === "Administrador") {
        const { data: admins, error: adminsError } = await adminClient
          .from("runova_members")
          .select("user_id")
          .eq("role", "Administrador");
        if (adminsError) throw adminsError;
        if (admins.length <= 1) return respond({ error: "Não é permitido remover o último administrador." }, 409);
      }

      const { error } = await adminClient.auth.admin.deleteUser(userId);
      if (error) throw error;
      return respond({ revoked: true, user_id: userId });
    }

    return respond({ error: "Acção desconhecida." }, 400);
  } catch (error) {
    console.error("manage-access failed:", error instanceof Error ? error.message : error);
    return respond({ error: error instanceof Error ? error.message : "Erro interno ao gerir o acesso." }, 500);
  }
});
