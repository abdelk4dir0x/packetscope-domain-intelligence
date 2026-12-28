/**
 * Curated service catalog for the activity storyline.
 *
 * Matching is deliberately suffix-based and conservative: a domain is assigned
 * to a service only when it equals a known suffix or is a subdomain of one.
 * Resource/CDN hosts are folded into their parent service so that a video
 * segment delivered by googlevideo.com is described as YouTube activity, not
 * as an unrelated destination. No IP address is ever a service identifier.
 */
import { isIpLiteral } from './ip.js';
import { normalizeDomain } from './normalize.js';

/** Common multi-label public suffixes, used only to derive eTLD+1 candidates. */
const PUBLIC_SUFFIXES = Object.freeze(new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'net.uk', 'sch.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.nz', 'net.nz', 'org.nz', 'govt.nz',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'co.kr', 'or.kr', 'go.kr', 'ne.kr',
  'com.br', 'com.mx', 'com.ar', 'com.co', 'com.tr', 'com.tw', 'com.hk',
  'com.sg', 'com.my', 'com.ph', 'com.vn', 'com.pl', 'com.ua', 'com.ua',
  'co.in', 'net.in', 'org.in', 'gen.in', 'firm.in',
  'co.za', 'com.ng', 'co.ke', 'com.eg',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn',
  'com.ru', 'net.ru', 'org.ru',
  'com.es', 'com.pt', 'com.gr', 'com.ro', 'com.cz',
  'github.io', 'gitlab.io', 'pages.dev', 'netlify.app', 'vercel.app',
  'herokuapp.com', 'azurewebsites.net', 'cloudfront.net'
]));

const SERVICE_LIST = [
  // Video and streaming media
  ['youtube', 'YouTube', 'Video streaming', 'video', ['youtube.com', 'youtu.be', 'youtube-nocookie.com', 'youtube.googleapis.com'], ['googlevideo.com', 'ytimg.com', 'ggpht.com', 'gvt1.com', 'gvt2.com']],
  ['netflix', 'Netflix', 'Video streaming', 'video', ['netflix.com', 'netflix.net'], ['nflxvideo.net', 'nflximg.net', 'nflxext.com']],
  ['tiktok', 'TikTok', 'Video streaming', 'video', ['tiktok.com', 'tiktokv.com'], ['tiktokcdn.com', 'tiktokcdn-us.com', 'byteimg.com', 'bytedanceapi.com', 'musical.ly']],
  ['twitch', 'Twitch', 'Video streaming', 'video', ['twitch.tv'], ['jtvnw.net', 'twitchcdn.net', 'cloudfront.net']],
  ['vimeo', 'Vimeo', 'Video streaming', 'video', ['vimeo.com'], ['vimeocdn.com']],
  ['hulu', 'Hulu', 'Video streaming', 'video', ['hulu.com'], ['hulustream.com']],
  ['disney-plus', 'Disney+', 'Video streaming', 'video', ['disneyplus.com', 'disney.com'], ['dssott.com']],
  ['prime-video', 'Prime Video', 'Video streaming', 'video', ['amazon.com', 'primevideo.com'], ['a2z.com', 'cloudfront.net']],
  ['dailymotion', 'Dailymotion', 'Video streaming', 'video', ['dailymotion.com'], ['dmcdn.net']],
  ['bilibili', 'Bilibili', 'Video streaming', 'video', ['bilibili.com'], ['biliapi.net', 'bilivideo.com']],

  // Social networks
  ['instagram', 'Instagram', 'Social media', 'social', ['instagram.com'], ['cdninstagram.com', 'fbcdn.net', 'igcdn.com']],
  ['facebook', 'Facebook', 'Social media', 'social', ['facebook.com', 'fb.com', 'messenger.com'], ['fbcdn.net', 'fbsbx.com']],
  ['x-twitter', 'X (Twitter)', 'Social media', 'social', ['twitter.com', 'x.com', 't.co'], ['twimg.com', 'twitteroembed.com']],
  ['linkedin', 'LinkedIn', 'Social media', 'social', ['linkedin.com'], ['licdn.com']],
  ['reddit', 'Reddit', 'Social media', 'social', ['reddit.com'], ['redd.it', 'thumbs.redditmedia.com']],
  ['pinterest', 'Pinterest', 'Social media', 'social', ['pinterest.com'], ['pinimg.com']],
  ['snapchat', 'Snapchat', 'Social media', 'social', ['snapchat.com'], ['scdn.co']],

  // Messaging and collaboration
  ['whatsapp', 'WhatsApp', 'Messaging', 'messaging', ['whatsapp.com', 'whatsapp.net'], ['whatsapp-cdn.com']],
  ['telegram', 'Telegram', 'Messaging', 'messaging', ['telegram.org', 'telegram.me', 't.me'], ['telegramcdn.com', 'telesco.pe']],
  ['discord', 'Discord', 'Messaging', 'messaging', ['discord.com', 'discordapp.com', 'discord.gg'], ['discordcdn.com']],
  ['slack', 'Slack', 'Messaging', 'messaging', ['slack.com'], ['slack-files.com', 'slack-edge.com']],
  ['teams', 'Microsoft Teams', 'Messaging', 'messaging', ['teams.microsoft.com', 'teams.live.com'], ['teamscdn.microsoft.com']],
  ['signal', 'Signal', 'Messaging', 'messaging', ['signal.org', 'signal.group'], ['signal.org']],
  ['wechat', 'WeChat', 'Messaging', 'messaging', ['wechat.com', 'weixin.qq.com'], ['qq.com']],
  ['zoom', 'Zoom', 'Messaging', 'messaging', ['zoom.us', 'zoom.com'], ['zoomcdn.com']],

  // Email
  ['gmail', 'Gmail', 'Email', 'email', ['mail.google.com', 'gmail.com'], ['googlemail.com']],
  ['outlook-mail', 'Outlook Mail', 'Email', 'email', ['outlook.office.com', 'outlook.live.com', 'hotmail.com', 'live.com'], ['office365.com']],
  ['yahoo-mail', 'Yahoo Mail', 'Email', 'email', ['mail.yahoo.com', 'yahoo.com'], ['yimg.com']],
  ['protonmail', 'Proton Mail', 'Email', 'email', ['protonmail.com', 'proton.me'], ['protonmail.ch']],
  ['zoho-mail', 'Zoho Mail', 'Email', 'email', ['zoho.com'], ['zoho.eu']],

  // Cloud and file storage
  ['google-drive', 'Google Drive', 'Cloud storage', 'cloud', ['drive.google.com', 'docs.google.com'], ['googleusercontent.com']],
  ['onedrive', 'OneDrive', 'Cloud storage', 'cloud', ['onedrive.live.com', 'sharepoint.com'], ['1drv.ms']],
  ['dropbox', 'Dropbox', 'Cloud storage', 'cloud', ['dropbox.com'], ['dropboxusercontent.com']],
  ['box', 'Box', 'Cloud storage', 'cloud', ['box.com'], ['boxcdn.net']],
  ['icloud', 'iCloud', 'Cloud storage', 'cloud', ['icloud.com'], ['icloud-content.com']],
  ['mega', 'MEGA', 'Cloud storage', 'cloud', ['mega.nz'], ['mega.co.nz']],

  // Developer and package services
  ['github', 'GitHub', 'Software development', 'dev', ['github.com', 'gist.github.com'], ['githubusercontent.com', 'github.io']],
  ['gitlab', 'GitLab', 'Software development', 'dev', ['gitlab.com'], ['gitlabusercontent.com']],
  ['stackoverflow', 'Stack Overflow', 'Software development', 'dev', ['stackoverflow.com', 'stackexchange.com'], ['stackoverflowcdn.com']],
  ['npm', 'npm', 'Software development', 'dev', ['npmjs.com', 'npmjs.org'], ['npmcdn.com']],
  ['pypi', 'PyPI', 'Software development', 'dev', ['pypi.org', 'python.org'], ['pypicdn.org']],
  ['docker-hub', 'Docker Hub', 'Software development', 'dev', ['docker.com'], ['dockerusercontent.com']],

  // Search, music, news, gaming, VPN
  ['google-search', 'Google Search', 'Search', 'search', ['google.com', 'google.co.uk'], ['googleusercontent.com']],
  ['bing', 'Bing', 'Search', 'search', ['bing.com'], ['bing.net']],
  ['duckduckgo', 'DuckDuckGo', 'Search', 'search', ['duckduckgo.com'], ['duckduckgousercontent.com']],
  ['spotify', 'Spotify', 'Music', 'music', ['spotify.com'], ['spotifycdn.com', 'scdn.co']],
  ['apple-music', 'Apple Music', 'Music', 'music', ['music.apple.com'], ['mzstatic.com']],
  ['soundcloud', 'SoundCloud', 'Music', 'music', ['soundcloud.com'], ['sndcdn.com']],
  ['steam', 'Steam', 'Gaming', 'gaming', ['steampowered.com', 'steamcommunity.com'], ['steamstatic.com', 'akamai.steamstatic.com']],
  ['epic-games', 'Epic Games', 'Gaming', 'gaming', ['epicgames.com'], ['epicgamescdn.com']],
  ['xbox', 'Xbox', 'Gaming', 'gaming', ['xbox.com', 'xboxlive.com'], ['xboxcdn.net']],
  ['nordvpn', 'NordVPN', 'VPN', 'vpn', ['nordvpn.com'], ['nordcdn.com']],
  ['expressvpn', 'ExpressVPN', 'VPN', 'vpn', ['expressvpn.com'], []],

  // Remote access vendors (port-based generic services are added separately)
  ['teamviewer', 'TeamViewer', 'Remote access', 'remote', ['teamviewer.com'], ['teamviewer.io']],
  ['anydesk', 'AnyDesk', 'Remote access', 'remote', ['anydesk.com'], ['anydesk.net']],

  // Background infrastructure. These are folded into one background line rather
  // than presented as independent user actions.
  ['google-ads', 'Advertising and telemetry', 'Advertising', 'ads', ['doubleclick.net', 'googlesyndication.com', 'googleadservices.com', 'googletagmanager.com', 'google-analytics.com', 'googletagservices.com'], ['googlesyndication.com']],
  ['facebook-ads', 'Advertising and telemetry', 'Advertising', 'ads', ['facebook.net'], ['connect.facebook.net']],
  ['scorecard', 'Advertising and telemetry', 'Advertising', 'ads', ['scorecardresearch.com'], []],
  ['microsoft-update', 'Software update', 'Update', 'update', ['update.microsoft.com', 'windowsupdate.com', 'microsoft.com'], ['ws.microsoft.com', 'delivery.mp.microsoft.com']],
  ['apple-update', 'Software update', 'Update', 'update', ['apple.com'], ['swscan.apple.com', 'appldnld.apple.com']],
  ['adobe-update', 'Software update', 'Update', 'update', ['adobe.com'], ['adobedc.net']],
  ['cloudflare', 'Content delivery', 'CDN', 'cdn', ['cloudflare.com'], ['cloudflare.net']],
  ['amazon-cdn', 'Content delivery', 'CDN', 'cdn', ['amazonaws.com', 'cloudfront.net'], ['akamaized.net']],
  ['akamai', 'Content delivery', 'CDN', 'cdn', ['akamai.com', 'akamaized.net', 'akamaihd.net'], []],
  ['fastly', 'Content delivery', 'CDN', 'cdn', ['fastly.net', 'fastly.com'], []]
];

function service(id, label, category, kind, domains = [], resources = []) {
  return Object.freeze({ id, label, category, kind, domains: Object.freeze([...domains]), resources: Object.freeze([...resources]) });
}

const SERVICES = Object.freeze(SERVICE_LIST.map(item => service(...item)));
const SUFFIX_INDEX = (() => {
  const index = new Map();
  for (const entry of SERVICES) {
    for (const suffix of entry.domains) addSuffix(index, suffix, entry, 'primary');
    for (const suffix of entry.resources) addSuffix(index, suffix, entry, 'resource');
  }
  return [...index.entries()]
    .sort((a, b) => b[0].length - a[0].length || a[0].localeCompare(b[0]))
    .map(([suffix, matches]) => ({ suffix, matches }));
})();

function addSuffix(index, suffix, entry, role) {
  const value = String(suffix ?? '').toLowerCase().replace(/\.$/, '');
  if (!value) return;
  if (!index.has(value)) index.set(value, []);
  if (!index.get(value).some(item => item.entry.id === entry.id && item.role === role)) {
    index.get(value).push({ entry, role });
  }
}

function canonicalName(value) {
  if (!value || typeof value !== 'string' || isIpLiteral(value)) return null;
  const result = normalizeDomain(value);
  if (result.error || isIpLiteral(result.value.canonical)) return null;
  return result.value.canonical;
}

/** Derive a registrable-domain candidate using a small, conservative suffix list. */
export function registrableDomain(value) {
  const name = canonicalName(value);
  if (!name) return null;
  const labels = name.split('.');
  if (labels.length <= 2) return name;
  const lastTwo = labels.slice(-2).join('.');
  if (PUBLIC_SUFFIXES.has(lastTwo) && labels.length >= 3) return labels.slice(-3).join('.');
  return lastTwo;
}

/**
 * Return the best matching service for a DNS name. The most specific suffix
 * wins; exact eTLD+1 matches are preferred over resource hosts so that a
 * first-party domain is never mislabelled as its own CDN.
 */
export function matchService(value) {
  const name = canonicalName(value);
  if (!name) return null;
  const candidates = [name];
  const registrable = registrableDomain(name);
  if (registrable && registrable !== name) candidates.push(registrable);
  for (const candidate of candidates) {
    for (const { suffix, matches } of SUFFIX_INDEX) {
      if (candidate !== suffix && !candidate.endsWith(`.${suffix}`)) continue;
      const primary = matches.find(item => item.role === 'primary');
      const chosen = primary ?? matches[0];
      return Object.freeze({
        ...chosen.entry,
        role: chosen.role,
        matchedSuffix: suffix,
        source: 'domain'
      });
    }
  }
  return null;
}

const PORT_SERVICES = Object.freeze(new Map([
  [20, ['ftp', 'FTP', 'File transfer', 'file']],
  [21, ['ftp', 'FTP', 'File transfer', 'file']],
  [22, ['ssh', 'SSH', 'Remote access', 'remote']],
  [25, ['smtp', 'SMTP', 'Email', 'email']],
  [110, ['pop3', 'POP3', 'Email', 'email']],
  [143, ['imap', 'IMAP', 'Email', 'email']],
  [465, ['smtp', 'SMTP over TLS', 'Email', 'email']],
  [587, ['smtp', 'SMTP submission', 'Email', 'email']],
  [993, ['imaps', 'IMAP over TLS', 'Email', 'email']],
  [995, ['pop3s', 'POP3 over TLS', 'Email', 'email']],
  [3389, ['rdp', 'Remote Desktop', 'Remote access', 'remote']],
  [5985, ['winrm', 'WinRM', 'Remote access', 'remote']],
  [5986, ['winrm', 'WinRM over TLS', 'Remote access', 'remote']],
  [5900, ['vnc', 'VNC', 'Remote access', 'remote']],
  [5901, ['vnc', 'VNC', 'Remote access', 'remote']],
  [5902, ['vnc', 'VNC', 'Remote access', 'remote']],
  [6667, ['irc', 'IRC', 'Messaging', 'messaging']],
  [6697, ['irc', 'IRC over TLS', 'Messaging', 'messaging']],
  [7000, ['irc', 'IRC', 'Messaging', 'messaging']],
  [53, ['dns', 'DNS', 'Name resolution', 'dns']],
  [853, ['dot', 'DNS over TLS', 'Name resolution', 'dns']]
]));

/** Port-derived service identity, used only when no DNS name identifies a service. */
export function serviceForPort(port, transport = 'TCP') {
  const value = Number(port);
  if (!Number.isInteger(value)) return null;
  if (transport === 'UDP' && (value === 443 || value === 80)) {
    return Object.freeze({ id: 'quic', label: 'QUIC', category: 'Web', kind: 'web', role: 'primary', matchedSuffix: null, source: 'port' });
  }
  const definition = PORT_SERVICES.get(value);
  if (!definition) return null;
  const [id, label, category, kind] = definition;
  return Object.freeze({ id, label, category, kind, role: 'primary', matchedSuffix: null, source: 'port' });
}

export const WEB_SERVICE = Object.freeze({
  id: 'web', label: 'Web service', category: 'Web', kind: 'web', role: 'primary', matchedSuffix: null, source: 'fallback'
});

const MEDIA_CONTENT_TYPE = /^(?:video\/|audio\/|application\/(?:dash\+xml|vnd\.apple\.mpegurl|x-mpegurl|mpegurl))/i;
const MEDIA_PATH = /(?:videoplayback|\/watch(?:\/|$)|[?&](?:v|video_id|vid)=|\/v\/|\/video\/|\/playback|\.m3u8(?:\?|$|\/)|\.mp4(?:\?|$)|\.webm(?:\?|$))/i;

export function isMediaContentType(contentType) {
  return Boolean(contentType && MEDIA_CONTENT_TYPE.test(String(contentType)));
}

/** Stable media identity from a request path, never from raw packet bytes. */
export function mediaKeyFor(path, contentType, destinationName) {
  if (!path && !isMediaContentType(contentType)) return null;
  const name = canonicalName(destinationName) ?? String(destinationName ?? 'resource');
  let pathValue = String(path ?? '').trim();
  if (!pathValue.startsWith('/')) pathValue = `/${pathValue}`;
  let parsed;
  try { parsed = new URL(pathValue, 'http://storyline.invalid'); } catch { parsed = null; }
  if (parsed) {
    for (const key of ['v', 'video_id', 'vid', 'id']) {
      const value = parsed.searchParams.get(key);
      if (value && /^[\w-]{1,64}$/.test(value)) return `${name}|${key}:${value}`;
    }
    const match = /(?:^\/v\/|^\/video\/|\/videoplayback\/)([\w-]{1,64})/.exec(parsed.pathname);
    if (match) return `${name}|item:${match[1]}`;
  }
  if (isMediaContentType(contentType)) return `${name}|media-stream`;
  if (path && MEDIA_PATH.test(path)) return `${name}|${String(path).slice(0, 120)}`;
  return null;
}

/** True when a request carries media-like evidence worth narrating. */
export function looksLikeMedia(path, contentType, service, bytesReceived = 0, threshold = 1_048_576) {
  if (mediaKeyFor(path, contentType, 'media')) return true;
  if (service?.kind === 'video' && bytesReceived >= threshold) return true;
  return false;
}

/** Generic service list for documentation/tests; catalog order is stable. */
export function serviceCatalog() {
  return SERVICES.map(entry => ({ ...entry, domains: [...entry.domains], resources: [...entry.resources] }));
}
