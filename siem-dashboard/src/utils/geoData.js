/**
 * Lightweight IP → approximate geo lookup.
 * In production this would call a real GeoIP API.
 * We map the demo IPs to known coordinates + metadata.
 */

const GEO_DB = [
  // Public / suspicious IPs from demo alerts & logs
  { ip: '203.0.113.45',  lat:  35.6762, lon: 139.6503, city: 'Tokyo',        country: 'Japan',          threat: true  },
  { ip: '198.51.100.22', lat:  51.5074, lon:  -0.1278, city: 'London',       country: 'United Kingdom', threat: true  },
  { ip: '185.220.101.5', lat:  52.5200, lon:  13.4050, city: 'Berlin',       country: 'Germany',        threat: true  },
  { ip: '91.108.4.200',  lat:  55.7558, lon:  37.6173, city: 'Moscow',       country: 'Russia',         threat: true  },
  { ip: '45.33.32.156',  lat:  37.7749, lon: -122.4194,city: 'San Francisco',country: 'USA',            threat: false },
  { ip: '104.21.14.101', lat:  40.7128, lon:  -74.0060,city: 'New York',     country: 'USA',            threat: false },
  { ip: '172.67.68.228', lat:  48.8566, lon:   2.3522, city: 'Paris',        country: 'France',         threat: false },
  { ip: '1.1.1.1',       lat: -33.8688, lon: 151.2093, city: 'Sydney',       country: 'Australia',      threat: false },
  { ip: '8.8.8.8',       lat:  37.4220, lon: -122.0841,city: 'Mountain View',country: 'USA',            threat: false },
  { ip: '114.114.114.114',lat: 32.0617, lon: 118.7778, city: 'Nanjing',      country: 'China',          threat: true  },
  { ip: '77.88.8.8',     lat:  55.7558, lon:  37.6173, city: 'Moscow',       country: 'Russia',         threat: true  },
  { ip: '5.188.206.14',  lat:  59.9139, lon:  10.7522, city: 'Oslo',         country: 'Norway',         threat: true  },
];

// Internal / private IPs — map to approximate office locations
const INTERNAL_GEO = { lat: 37.7749, lon: -122.4194, city: 'HQ (Internal)', country: 'USA', threat: false };

function isPrivate(ip) {
  return (
    ip.startsWith('192.168.') ||
    ip.startsWith('10.')      ||
    ip.startsWith('172.16.')  ||
    ip.startsWith('172.17.')  ||
    ip === 'localhost'         ||
    ip === '127.0.0.1'
  );
}

export function getGeoForIp(ip) {
  const found = GEO_DB.find((e) => e.ip === ip);
  if (found) return found;
  if (isPrivate(ip)) return { ip, ...INTERNAL_GEO };
  // Unknown public IP — random-ish but deterministic placement
  const hash = ip.split('.').reduce((acc, n) => acc + parseInt(n || 0, 10), 0);
  return {
    ip,
    lat: ((hash * 37) % 160) - 80,
    lon: ((hash * 53) % 360) - 180,
    city: 'Unknown',
    country: 'Unknown',
    threat: true,
  };
}

export function getGeoForIps(ips) {
  return ips.map((ip) => ({ ...getGeoForIp(ip), ip }));
}

// Convert lat/lon to SVG x/y on a 1000×500 equirectangular projection
export function latLonToXY(lat, lon, width = 1000, height = 500) {
  const x = ((lon + 180) / 360) * width;
  const y = ((90 - lat) / 180) * height;
  return { x, y };
}
