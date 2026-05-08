import os from 'os';

let cachedPodId: string | null = null;

function getPrimaryIPv4(): string {
  if (process.env.POD_IP) return process.env.POD_IP;

  const nets = os.networkInterfaces();
  for (const ifaces of Object.values(nets)) {
    for (const iface of ifaces || []) {
      if (!iface.internal && iface.family === 'IPv4') {
        return iface.address;
      }
    }
  }
  return '';
}

export function getPodId(): string {
  if (cachedPodId) return cachedPodId;

  if (process.env.POD_NAME) {
    cachedPodId = process.env.POD_NAME;
    return cachedPodId;
  }

  const hostname = os.hostname();
  const localIp = getPrimaryIPv4();
  return localIp ? `${hostname}-${localIp}` : hostname;
}

export function getPodMeta() {
  const localIp = getPrimaryIPv4();
  return {
    pod_id: getPodId(),
    cluster_name: process.env.CLUSTER_NAME || 'default',
    namespace: process.env.POD_NAMESPACE || 'default',
    pod_ip: localIp,
    hostname: os.hostname(),
  };
}
