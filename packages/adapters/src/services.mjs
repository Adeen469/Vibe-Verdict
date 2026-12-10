// Sandbox database/cache service definitions (Phase 4).
// Services run on an internal-only Docker network with dummy credentials
// that exist only inside the throwaway sandbox. Pure data + argv builders.
export const SERVICE_DEFS = Object.freeze({
  postgres: {
    image: 'postgres:16-alpine', port: 5432,
    env: { POSTGRES_USER: 'vibe', POSTGRES_PASSWORD: 'vibe-sandbox-only', POSTGRES_DB: 'vibe_sandbox' },
    appEnv: (host) => ({ DATABASE_URL: `postgres://vibe:vibe-sandbox-only@${host}:5432/vibe_sandbox` }),
    health: ['pg_isready', '-U', 'vibe'],
  },
  mysql: {
    image: 'mysql:8', port: 3306,
    env: { MYSQL_USER: 'vibe', MYSQL_PASSWORD: 'vibe-sandbox-only', MYSQL_DATABASE: 'vibe_sandbox', MYSQL_RANDOM_ROOT_PASSWORD: 'yes' },
    appEnv: (host) => ({ DATABASE_URL: `mysql://vibe:vibe-sandbox-only@${host}:3306/vibe_sandbox` }),
    health: ['mysqladmin', 'ping', '-h', '127.0.0.1'],
  },
  mongo: {
    image: 'mongo:7', port: 27017, env: {},
    appEnv: (host) => ({ MONGODB_URI: `mongodb://${host}:27017/vibe_sandbox` }),
    health: ['mongosh', '--quiet', '--eval', 'db.runCommand({ping:1})'],
  },
  redis: {
    image: 'redis:7-alpine', port: 6379, env: {},
    appEnv: (host) => ({ REDIS_URL: `redis://${host}:6379/0` }),
    health: ['redis-cli', 'ping'],
  },
});
export const SERVICE_NAMES = Object.keys(SERVICE_DEFS);

/** Guess needed services from dependency names (node + python, lower-cased). */
export function detectServices(depNames = []) {
  const deps = new Set([...depNames].map((d) => String(d).toLowerCase()));
  const out = [];
  if (['pg', 'postgres', 'psycopg', 'psycopg2', 'psycopg2-binary', 'asyncpg'].some((d) => deps.has(d))) out.push('postgres');
  if (['mysql2', 'mysql', 'pymysql', 'mysqlclient', 'aiomysql'].some((d) => deps.has(d))) out.push('mysql');
  if (['mongodb', 'mongoose', 'pymongo', 'motor'].some((d) => deps.has(d))) out.push('mongo');
  if (['redis', 'ioredis', 'aioredis'].some((d) => deps.has(d))) out.push('redis');
  return out;
}

/** docker run argv for one service: capped, internal network, no host port. */
export function serviceRunArgs(name, { network, containerName }) {
  const def = SERVICE_DEFS[name];
  if (!def) throw new Error(`unknown sandbox service: ${name}`);
  if (!/^[a-z0-9][a-z0-9_.-]*$/i.test(network ?? '') || !/^[a-z0-9][a-z0-9_.-]*$/i.test(containerName ?? ''))
    throw new Error('invalid network/container name');
  const args = ['run', '--detach', '--name', containerName, '--network', network,
    '--cpus=1', '--memory=1g', '--memory-swap=1g', '--pids-limit=128',
    '--cap-drop=ALL', '--security-opt=no-new-privileges'];
  for (const [k, v] of Object.entries(def.env)) args.push('--env', `${k}=${v}`);
  args.push(def.image);
  return args;
}

/** Env vars to inject into the app container for the given services. */
export function appEnvForServices(names = [], hostFor = (n) => `vibe-${n}`) {
  const env = {};
  for (const n of names) {
    if (!SERVICE_DEFS[n]) throw new Error(`unknown sandbox service: ${n}`);
    Object.assign(env, SERVICE_DEFS[n].appEnv(hostFor(n)));
  }
  return env;
}
