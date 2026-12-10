export { STACKS, detectFromPackageJson, detectPackageManager, detectStackInDir } from './detect.mjs';
export { DOCKERIGNORE, INTERNAL_PORT, findEntryFile, planFor, startCommandFor } from './dockerfile.mjs';
export { PYTHON_STACKS, detectPython, parsePythonDeps, pythonDockerfile, pythonStartCommand } from './python.mjs';
export { SERVICE_DEFS, SERVICE_NAMES, appEnvForServices, detectServices, serviceRunArgs } from './services.mjs';
