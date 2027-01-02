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
    return respond({ error: "A função de criação de utilizadores não está configurada." }, 500);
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
      return respond({ error: "Apenas administradores podem criar utilizadores." }, 403);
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

    const input = body as Record<string, unknown>;
    const name = typeof input.name === "string" ? input.name.trim() : "";
    const email = typeof input.email === "string" ? input.email.trim().toLowerCase() : "";
    const password = typeof input.password === "string" ? input.password : "";
    const role = input.role;
    const permissions = input.permissions;
    if (!name || name.length > 150) return respond({ error: "Informe um nome válido." }, 400);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return respond({ error: "Informe um e-mail válido." }, 400);
    if (password.length < 12 || password.length > 128) {
      return respond({ error: "A palavra-passe temporária deve ter entre 12 e 128 caracteres." }, 400);
    }
    if (role !== "Administrador" && role !== "Operador") {
      return respond({ error: "Perfil de acesso inválido." }, 400);
    }
    if (!Array.isArray(permissions) || permissions.some((item) => typeof item !== "string" || !validPermissions.has(item))) {
      return respond({ error: "A lista de permissões contém valores inválidos." }, 400);
    }
    if (role === "Operador" && permissions.length === 0) {
      return respond({ error: "Seleccione pelo menos uma permissão para o utilizador." }, 400);
    }

    const { data: existingMember, error: existingMemberError } = await adminClient
      .from("runova_members")
      .select("user_id,email,name")
      .eq("email", email)
      .maybeSingle();
    if (existingMemberError) throw existingMemberError;
    if (existingMember) {
      const { data: existingAuth, error: existingAuthError } = await adminClient.auth.admin.getUserById(existingMember.user_id);
      if (existingAuthError && existingAuthError.status !== 404) {
        throw existingAuthError;
      }
      if (existingAuth.user) {
        const authChanges: { email?: string; email_confirm?: boolean; password: string; user_metadata: Record<string, unknown> } = {
          password,
          user_metadata: { ...existingAuth.user.user_metadata, full_name: name },
        };
        if (existingAuth.user.email?.toLowerCase() !== email) {
          authChanges.email = email;
          authChanges.email_confirm = true;
        }

        const { error: updateAuthError } = await adminClient.auth.admin.updateUserById(existingMember.user_id, authChanges);
        if (updateAuthError) throw updateAuthError;

        const { data: member, error: updateMemberError } = await callerClient.rpc("manage_runova_member", {
          p_action: "update",
          p_user_id: existingMember.user_id,
          p_email: email,
          p_name: name,
          p_role: role,
          p_permissions: role === "Administrador" ? adminPermissions : [...new Set(permissions)],
        });
        if (updateMemberError) throw updateMemberError;

        return respond({ member, reused: true });
      }

      const { error: removeOrphanError } = await adminClient
        .from("runova_members")
        .delete()
        .eq("user_id", existingMember.user_id);
      if (removeOrphanError) throw removeOrphanError;
    }

    const normalizedPermissions = role === "Administrador" ? adminPermissions : [...new Set(permissions)];
    const { data: created, error: createError } = await adminClient.auth.admin.createUser({
      email,
      password,
      email_confirm: true,
      user_metadata: { full_name: name },
    });
    if (createError) {
      return respond({ error: createError.message }, createError.status === 422 ? 409 : 400);
    }
    if (!created.user) throw new Error("Supabase Auth não devolveu a conta criada.");

    const { data: existingMembership, error: existingMembershipError } = await adminClient
      .from("runova_members")
      .select("user_id,email,name")
      .eq("user_id", created.user.id)
      .maybeSingle();
    if (existingMembershipError) throw existingMembershipError;
    if (existingMembership) {
      if (created.user.email?.toLowerCase() !== email) {
        return respond({ error: "Esta conta Auth já está associada a outro e-mail." }, 409);
      }

      const { error: updateAuthError } = await adminClient.auth.admin.updateUserById(existingMembership.user_id, {
        password,
        user_metadata: { ...created.user.user_metadata, full_name: name },
      });
      if (updateAuthError) throw updateAuthError;

      const { data: member, error: updateMemberError } = await callerClient.rpc("manage_runova_member", {
        p_action: "update",
        p_user_id: existingMembership.user_id,
        p_email: email,
        p_name: name,
        p_role: role,
        p_permissions: role === "Administrador" ? adminPermissions : [...new Set(permissions)],
      });
      if (updateMemberError) throw updateMemberError;

      return respond({ member, reused: true });
    }

    const { data: member, error: memberError } = await adminClient
      .from("runova_members")
      .insert({
        user_id: created.user.id,
        email,
        name,
        role,
        permissions: normalizedPermissions,
      })
      .select("user_id,email,name,role,permissions")
      .single();
    if (memberError) {
      const { error: rollbackError } = await adminClient.auth.admin.deleteUser(created.user.id);
      if (rollbackError) console.error("Could not roll back new Auth user:", rollbackError.message);
      throw memberError;
    }

    return respond({ member, reused: false });
  } catch (error) {
    const message = error instanceof Error
      ? error.message
      : error && typeof error === "object" && "message" in error && typeof error.message === "string"
      ? error.message
      : "Erro interno ao criar utilizador.";
    console.error("create-system-user failed:", message);
    return respond({ error: message }, 500);
  }
});
