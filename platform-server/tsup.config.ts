import { execSync } from 'child_process';

export default {
  entry: ['src/index.ts', 'src/migrate.ts', 'src/rules-sync.ts'],
  format: ['esm'],
  dts: false,
  clean: true,
  target: 'node18',
  async onSuccess() {
    execSync('cp -r ../platform-ui/dist/. dist/public/', { stdio: 'inherit' });
  },
};
