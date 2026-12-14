// Uso: node kc-users.mjs check <usuario>
//      node kc-users.mjs register <email> <nombre> <apellido>
//      node kc-users.mjs migrate [--apply]      (sin --apply solo simula)
import { randomBytes } from 'node:crypto';

const {
  KC = 'http://keycloak:8080', REALM = 'mobile-realm',
  KC_CLIENT_ID = 'user-migration', KC_CLIENT_SECRET,
  ODOO = 'http://odoo-server:8069', ODOO_DB = 'pocdb',
  ODOO_USER = 'admin', ODOO_PASS,
} = process.env;
const APP_CLIENT = 'mobile-app-client';

/* ---------- Keycloak (cuenta de servicio) ---------- */
async function kc(path, { method = 'GET', body } = {}) {
  const t = await fetch(`${KC}/realms/${REALM}/protocol/openid-connect/token`, {
    method: 'POST',
    body: new URLSearchParams({ grant_type: 'client_credentials', client_id: KC_CLIENT_ID, client_secret: KC_CLIENT_SECRET }),
  });
  if (!t.ok) throw new Error(`Token: HTTP ${t.status}`);
  const res = await fetch(`${KC}/admin/realms/${REALM}${path}`, {
    method,
    headers: { Authorization: `Bearer ${(await t.json()).access_token}`, 'Content-Type': 'application/json' },
    body: body && JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`${method} ${path}: HTTP ${res.status} ${await res.text()}`);
  const text = await res.text();
  return { data: text ? JSON.parse(text) : null, location: res.headers.get('location') };
}

const findUser = async (username) =>
  (await kc(`/users?${new URLSearchParams({ username, exact: 'true' })}`)).data[0] ?? null;

/* ---------- Odoo ---------- */
async function rpc(service, method, args) {
  const res = await fetch(`${ODOO}/jsonrpc`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', method: 'call', params: { service, method, args } }),
  });
  const json = await res.json();
  if (json.error) throw new Error(`Odoo: ${json.error.data?.message ?? json.error.message}`);
  return json.result;
}

let uid;
async function odoo(model, method, args, kwargs = {}) {
  uid ??= await rpc('common', 'authenticate', [ODOO_DB, ODOO_USER, ODOO_PASS, {}]);
  if (!uid) throw new Error('Odoo: login fallido');
  return rpc('object', 'execute_kw', [ODOO_DB, uid, ODOO_PASS, model, method, args, kwargs]);
}

/* ---------- Alta: usuario + rol + autorización en Odoo ---------- */
async function createUser(user, role) {
  const { location } = await kc('/users', { method: 'POST', body: user });
  const id = location.split('/').pop();
  try {
    const { data: roles } = await kc(`/users/${id}/role-mappings/realm/available`);
    const match = roles.find((r) => r.name === role);
    if (!match) throw new Error(`Rol ${role} no disponible en ${REALM}`);
    await kc(`/users/${id}/role-mappings/realm`, { method: 'POST', body: [match] });
    // Sin este registro, Odoo responde "no autorizado" aunque el login funcione
    await odoo('x_api_clientes', 'create', [{
      name: `${user.firstName} ${user.lastName}`, sub: id, email: user.email ?? false,
      client_id: APP_CLIENT, active: user.enabled,
    }]);
  } catch (err) {
    await kc(`/users/${id}`, { method: 'DELETE' }); // deshacer para poder reintentar
    throw err;
  }
  return id;
}

/* ---------- Registrar un usuario nuevo ---------- */
async function register(email, firstName, lastName) {
  const existing = await findUser(email);
  if (existing) return console.log(`Ya existe: ${existing.id}`);
  const password = randomBytes(12).toString('base64url');
  const id = await createUser({
    username: email, email, firstName, lastName, enabled: true,
    credentials: [{ type: 'password', value: password, temporary: true }],
  }, 'user-api');
  console.log(`Creado ${id}. Contraseña temporal: ${password}`);
}

/* ---------- Migrar desde x_api_usuarios ---------- */
// passlib: $pbkdf2-sha512$<iteraciones>$<salt>$<hash>, en base64 con "." en vez de "+"
function toCredential(passwordHash) {
  const [, scheme, iterations, salt, hash] = passwordHash.split('$');
  const decode = (s = '') => Buffer.from(s.replaceAll('.', '+'), 'base64');
  if (scheme !== 'pbkdf2-sha512' || decode(hash).length !== 64) return null;
  return {
    type: 'password',
    secretData: JSON.stringify({ value: decode(hash).toString('base64'), salt: decode(salt).toString('base64') }),
    credentialData: JSON.stringify({ algorithm: 'pbkdf2-sha512', hashIterations: Number(iterations) }),
  };
}

async function migrate(apply) {
  const rows = await odoo('x_api_usuarios', 'search_read', [[]], {
    fields: ['name', 'login', 'password_hash', 'rol_seguridad', 'active'],
    context: { active_test: false }, // incluye los bloqueados
  });
  for (const row of rows) {
    try {
      const credential = toCredential(row.password_hash);
      if (!credential) { console.log(`OMITIDO ${row.login}: hash inválido`); continue; }
      if (await findUser(row.login)) { console.log(`YA EXISTE ${row.login}`); continue; }
      if (!apply) { console.log(`SE MIGRARÍA ${row.login}`); continue; }
      const [firstName, ...rest] = row.name.trim().split(/\s+/);
      await createUser({
        username: row.login,
        email: row.login.includes('@') ? row.login : undefined,
        firstName, lastName: rest.join(' ') || firstName,
        enabled: row.active, emailVerified: true,
        credentials: [credential],
      }, row.rol_seguridad);
      console.log(`MIGRADO ${row.login}`);
    } catch (err) {
      console.error(`ERROR ${row.login}: ${err.message}`);
    }
  }
}

const [cmd, ...args] = process.argv.slice(2);
if (cmd === 'check') console.log((await findUser(args[0])) ?? 'No existe');
else if (cmd === 'register' && args.length === 3) await register(...args);
else if (cmd === 'migrate') await migrate(args.includes('--apply'));
else console.log('Comandos: check | register | migrate [--apply]');
