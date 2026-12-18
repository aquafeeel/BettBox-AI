/**
 * 覆写脚本源作者及仓库：@AIsouler https://github.com/AIsouler/MyClash
 * 分流管理自定义图标集：@aaANDkk https://github.com/aaANDkk/Qure_Style_SVG
 * 自定义分流远程规则集：@appshubcc https://github.com/appshubcc/bett-rules
 * ClaudeGuard × Bettbox 链式落地增强版（由 ClaudeGuard 可视化表单自动渲染生成）
 */

// @version 2026121801
const Compatible_With_Bettbox = { ruleOptionsEnable: true };

const ruleOptionsEnable = {
  '手动选择': true,
  '自动选择': false,

  'AI': true,
  'FCM': true,
  'YouTube': true,
  'Google': true,
  'GitHub': true,
  'Microsoft': true,
  'Apple': true,
  'Telegram': true,
  'Steam': true,
  'TikTok': true,
  'Twitter': true,
  'Meta': true,
  'Line': true,
  'Netflix': true,
  'Emby': true,
  'PikPak': true,
  'Spotify': true,
  'Crypto': true,
  'PayPal': true,
  'Patreon': true,
  'EHentai': true,
  'AdBlock': true,

  '极简国内外分流模式': false,
  '生成地区自动选择组': false,
  '生成链式落地节点与分组': true,
  '隐藏地区手动选择组': false,
  '分流组添加所有节点': false,
  '生成高低倍率组': false,
  '过滤低倍率节点': false,
  '过滤高倍率节点': false,
  '过滤非地区节点': true,
  '禁用内核QUIC流量': true,
  '优先国内DNS加速': true,
  '优先连接IPv6节点': false,
};

const prefixRules = [
  'RULE-SET,private,DIRECT',
];

// 受保护 AI 客户端进程与核心域名最高优先级锁入 AI 策略组（必须排在 directRules 之前，杜绝命中 geolocation-cn / microsoft_cn 直连抢跑）
const aiGuardPriorityRules = [
  'PROCESS-NAME,Antigravity.exe,AI',
  'PROCESS-NAME,Antigravity IDE.exe,AI',
  'PROCESS-NAME,language_server_windows_x64.exe,AI',
  'PROCESS-NAME,Claude.exe,AI',
  'PROCESS-NAME,claude.exe,AI',
  'PROCESS-NAME,ChatGPT.exe,AI',
  'PROCESS-NAME,codex.exe,AI',
  'DOMAIN,daily-cloudcode-pa.googleapis.com,AI',
  'DOMAIN,cloudcode-pa.googleapis.com,AI',
];

const directRules = [
  'RULE-SET,geolocation-cn,直连',
  'RULE-SET,games_cn,直连',
  'RULE-SET,synology,直连',
  'RULE-SET,nvidia_cn,直连',
  'RULE-SET,category-ai-cn,直连',
  'RULE-SET,apple_cn,直连',
  'RULE-SET,microsoft_cn,直连',
  'DOMAIN,fsend.cn,直连',
  'DOMAIN,international-gfe.download.nvidia.com,直连',
  'DOMAIN-SUFFIX,ctaiot.com,直连',
];

const excludeFilter =
  /群|返利|循环|官网|客服|网站|网址|获取|订阅|流量|到期|机场|下次|版本|官址|备用|过期|已用|联系|邮箱|工单|贩卖|通知|倒卖|防止|国内|地址|频道|电报|无法|说明|提示|访问|支持|教程|关注|更新|作者|加入|超时|收藏|优惠|福利|邀请|好友|失联|选择|剩余|公益|发布|DIZTNA|通路|登录|禁止|定时|渠道|牢记|永久|余额|阁下|本站|刷新|导航|建议|重置|以下|过滤|⚠️|@|t\.me\/\+|\bexpire\b|\bhttps?:\/\/|\.com|\btraffic\b/iu;

const blockQuicRules = ['AND,((NETWORK,UDP),(DST-PORT,443)),REJECT'];

const directProxies = [
  {
    name: '🇨🇳 直连 | IPv4优先',
    type: 'direct',
    'ip-version': 'ipv4-prefer',
  },
  {
    name: '🇨🇳 直连 | IPv6优先',
    type: 'direct',
    'ip-version': 'ipv6-prefer',
  },
];

const iconBaseUrl = 'https://cdn.jsdelivr.net/gh/appshubcc/Qure_Style_SVG@main/icon/svg/';
const ruleSetBaseUrl = 'https://cdn.jsdelivr.net/gh/appshubcc/bett-rules@meta/geo/';
const directTestUrl = 'http://dns.alidns.com';

const regionDefinitions = [
  {
    name: '香港',
    flag: '🇭🇰',
    regex: /🇭🇰|香港|(?<![A-Za-z])HKG?(?![A-Za-z])|hong\s*kong/i,
    icon: `${iconBaseUrl}flag/Hong_Kong.svg`,
    default: true,
  },
  {
    name: '日本',
    flag: '🇯🇵',
    regex: /🇯🇵|日本|东京|大阪|京都|(?<![A-Za-z])JPN?(?![A-Za-z])|japan/i,
    icon: `${iconBaseUrl}flag/Japan.svg`,
    default: true,
  },
  {
    name: '美国',
    flag: '🇺🇸',
    regex: /🇺🇸|美国|纽约|洛杉矶|旧金山|芝加哥|休斯顿|迈阿密|西雅图|波士顿|华盛顿|拉斯维加斯|圣何塞|(?<![A-Za-z])USA?(?![A-Za-z])|america|united\s*states/i,
    icon: `${iconBaseUrl}flag/United_States.svg`,
    default: true,
  },
  {
    name: '新加坡',
    flag: '🇸🇬',
    regex: /🇸🇬|新加坡|狮城|(?<![A-Za-z])SGP?(?![A-Za-z])|singapore/i,
    icon: `${iconBaseUrl}flag/Singapore.svg`,
    default: true,
  },
  {
    name: '台湾',
    flag: '🇹🇼',
    regex: /🇹🇼|台湾|台北|高雄|(?<![A-Za-z])TWN?(?![A-Za-z])|taiwan/i,
    icon: `${iconBaseUrl}flag/China_Taiwan.svg`,
    default: true,
  },
  {
    name: '韩国',
    flag: '🇰🇷',
    regex: /🇰🇷|(?<!北)(?:韩国|南韩)|首尔|汉城|仁川|春川|釜山|大邱|大田|光州|济州|(?<![A-Za-z])(?:KR|KOR|ICN|(?i:(?<!north\s*)korean?|seoul|incheon|chuncheon|busan|pusan|jeju))(?![A-Za-z])/,
    icon: `${iconBaseUrl}flag/South_Korea.svg`,
    default: false,
  },
];

const customRegionDefinitions =
  typeof bettboxCustomRegions !== 'undefined' && Array.isArray(bettboxCustomRegions)
    ? bettboxCustomRegions
      .filter((r) => r && typeof r.name === 'string' && typeof r.regex === 'string')
      .map((r) => {
        let reg;
        try {
          const match = r.regex.match(/^\/(.+)\/([a-z]*)$/i);
          const source = match ? match[1] : r.regex.trim();
          if (!source) throw new SyntaxError('empty pattern');
          reg = new RegExp(source, `${match ? match[2].replace(/[gyi]/gi, '') : ''}i`);
        } catch {
          reg = new RegExp(RegExp.escape(r.name), 'i');
        }
        return {
          name: r.name,
          regex: reg,
          icon: typeof r.icon === 'string' && r.icon ? r.icon : `${iconBaseUrl}common/Airport.svg`,
        };
      })
    : [];

const allAvailableRegions = [...regionDefinitions, ...customRegionDefinitions];

const enabledRegionNames =
  typeof bettboxRegions !== 'undefined' && Array.isArray(bettboxRegions) ? new Set(bettboxRegions) : null;
const activeRegionDefinitions = allAvailableRegions.filter((region) =>
  enabledRegionNames ? enabledRegionNames.has(region.name) : region.default,
);

const lowRateRegionName = '低倍率节点';
const highRateRegionName = '高倍率节点';

const rateRegionDefinitions = [
  {
    name: lowRateRegionName,
    regex: /^(?!.*(?:剩|期)).*(?:(?<![\d.])0(?:\.[0-5]|[*×✕✖⨯⨉倍]|x(?![A-Za-z])))|(?:(?:[*×✕✖⨯⨉]|(?<![A-Za-z])x)0(?:\.[0-5]\d*)?(?![\d.]))|^(?!.*(?:客户端|软件)).*下载|低倍|免费|(?<![A-Za-z])free(?![A-Za-z])/i,
    icon: `${iconBaseUrl}common/Available.svg`,
  },
  {
    name: highRateRegionName,
    regex: /(?:(?:[*×✕✖⨯⨉]|(?<![A-Za-z])x)(?:[2-9]\d*|[1-9]\d+)(?:\.\d+)?)|(?:(?<![\d.])(?:[2-9]\d*|[1-9]\d+)(?:\.\d+)?(?:倍|[*×✕✖⨯⨉]|x(?![A-Za-z])))/i,
    icon: `${iconBaseUrl}common/Airport.svg`,
  },
];

const allRegionDefinitions = [...activeRegionDefinitions, ...rateRegionDefinitions];

const ruleProviderCommonDomain = {
  type: 'http',
  format: 'mrs',
  interval: 86400,
  behavior: 'domain',
};
const ruleProviderCommonIpcidr = {
  type: 'http',
  format: 'mrs',
  interval: 86400,
  behavior: 'ipcidr',
};

const baseRuleProviders = {
  private: {
    ...ruleProviderCommonDomain,
    url: `${ruleSetBaseUrl}geosite/private.mrs`,
    path: './ruleset/private.mrs',
    'path-in-bundle': 'geo/geosite/private.mrs',
  },
  private_ip: {
    ...ruleProviderCommonIpcidr,
    url: `${ruleSetBaseUrl}geoip/private.mrs`,
    path: './ruleset/private_ip.mrs',
    'path-in-bundle': 'geo/geoip/private.mrs',
  },
  apple_cn: {
    ...ruleProviderCommonDomain,
    url: `${ruleSetBaseUrl}geosite/apple@cn.mrs`,
    path: './ruleset/apple@cn.mrs',
    'path-in-bundle': 'geo/geosite/apple@cn.mrs',
  },
  microsoft_cn: {
    ...ruleProviderCommonDomain,
    url: `${ruleSetBaseUrl}geosite/microsoft@cn.mrs`,
    path: './ruleset/microsoft@cn.mrs',
    'path-in-bundle': 'geo/geosite/microsoft@cn.mrs',
  },
  games_cn: {
    ...ruleProviderCommonDomain,
    url: `${ruleSetBaseUrl}geosite/category-games@cn.mrs`,
    path: './ruleset/category-games@cn.mrs',
    'path-in-bundle': 'geo/geosite/category-games@cn.mrs',
  },
  synology: {
    ...ruleProviderCommonDomain,
    url: `${ruleSetBaseUrl}geosite/synology.mrs`,
    path: './ruleset/synology.mrs',
    'path-in-bundle': 'geo/geosite/synology.mrs',
  },
  nvidia_cn: {
    ...ruleProviderCommonDomain,
    url: `${ruleSetBaseUrl}geosite/nvidia@cn.mrs`,
    path: './ruleset/nvidia@cn.mrs',
    'path-in-bundle': 'geo/geosite/nvidia@cn.mrs',
  },
  'geolocation-cn': {
    ...ruleProviderCommonDomain,
    url: `${ruleSetBaseUrl}geosite/geolocation-cn.mrs`,
    path: './ruleset/geolocation-cn.mrs',
    'path-in-bundle': 'geo/geosite/geolocation-cn.mrs',
  },
  'category-ai-cn': {
    ...ruleProviderCommonDomain,
    url: `${ruleSetBaseUrl}geosite/category-ai-cn.mrs`,
    path: './ruleset/category-ai-cn.mrs',
    'path-in-bundle': 'geo/geosite/category-ai-cn.mrs',
  },
  cn_ip: {
    ...ruleProviderCommonIpcidr,
    url: `${ruleSetBaseUrl}geoip/cn.mrs`,
    path: './ruleset/cn_ip.mrs',
    'path-in-bundle': 'geo/geoip/cn.mrs',
  },
  'geolocation-!cn': {
    ...ruleProviderCommonDomain,
    url: `${ruleSetBaseUrl}geosite/geolocation-!cn.mrs`,
    path: './ruleset/geolocation-!cn.mrs',
    'path-in-bundle': 'geo/geosite/geolocation-!cn.mrs',
  },
  fakeip_filter: {
    ...ruleProviderCommonDomain,
    url: `${ruleSetBaseUrl}geosite/fakeip-filter.mrs`,
    path: './ruleset/fakeip-filter.mrs',
    'path-in-bundle': 'geo/geosite/fakeip-filter.mrs',
  },
  cn: {
    ...ruleProviderCommonDomain,
    url: `${ruleSetBaseUrl}geosite/cn.mrs`,
    path: './ruleset/cn.mrs',
    'path-in-bundle': 'geo/geosite/cn.mrs',
  },
  douyin: {
    ...ruleProviderCommonDomain,
    url: `${ruleSetBaseUrl}geosite/douyin.mrs`,
    path: './ruleset/douyin.mrs',
    'path-in-bundle': 'geo/geosite/douyin.mrs',
  },
};

const groupBaseOption = {
  url: 'http://www.msftncsi.com/ncsi.txt',
  'max-failed-times': 3,
  'empty-fallback': 'REJECT',
};

const selectBaseOption = {
  ...groupBaseOption,
  type: 'select',
};

const urlTestBaseOption = {
  ...groupBaseOption,
  type: 'url-test',
  interval: 600,
  lazy: true,
  tolerance: 50,
  'exclude-type': 'DIRECT',
  icon: `${iconBaseUrl}common/Auto.svg`,
  hidden: true,
};

const baseGroups = [
  {
    name: '手动选择',
    baseOption: selectBaseOption,
    includeAll: true,
    icon: `${iconBaseUrl}common/Static.svg`,
  },
  {
    name: '自动选择',
    baseOption: urlTestBaseOption,
    includeAll: true,
    icon: `${iconBaseUrl}common/Auto.svg`,
  },
];

const rejectGroupProxies = ['REJECT', 'PASS', '直连', '默认代理'];

const serviceConfigs = [
  ...baseGroups,
  {
    name: 'AI',
    baseOption: selectBaseOption,
    defaultSelected: '美国',
    providers: {
      ai: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/category-ai-!cn.mrs`,
        path: './ruleset/ai.mrs',
        'path-in-bundle': 'geo/geosite/category-ai-!cn.mrs',
      },
      openai_ip: {
        ...ruleProviderCommonIpcidr,
        url: `${ruleSetBaseUrl}geoip/openai.mrs`,
        path: './ruleset/openai_ip.mrs',
        'path-in-bundle': 'geo/geoip/openai.mrs',
      },
    },
    icon: `${iconBaseUrl}common/Anthropic.svg`,
    rules: [
      'RULE-SET,ai,AI',
      'DOMAIN,cdn.usefathom.com,AI',
      'DOMAIN-SUFFIX,intercom.io,AI',
      'DOMAIN-SUFFIX,intercomcdn.com,AI',
    ],
    ipRules: ['RULE-SET,openai_ip,AI'],
  },
  {
    name: 'YouTube',
    baseOption: selectBaseOption,
    providers: {
      youtube: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/youtube.mrs`,
        path: './ruleset/youtube.mrs',
        'path-in-bundle': 'geo/geosite/youtube.mrs',
      },
    },
    icon: `${iconBaseUrl}common/YouTube.svg`,
    rules: ['RULE-SET,youtube,YouTube'],
  },
  {
    name: 'FCM',
    baseOption: selectBaseOption,
    direct: true,
    defaultSelected: '直连',
    providers: {
      googlefcm: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/googlefcm.mrs`,
        path: './ruleset/googlefcm.mrs',
        'path-in-bundle': 'geo/geosite/googlefcm.mrs',
      },
    },
    icon: `${iconBaseUrl}common/FCM.svg`,
    rules: ['RULE-SET,googlefcm,FCM'],
  },
  {
    name: 'Google',
    baseOption: selectBaseOption,
    providers: {
      google: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/google.mrs`,
        path: './ruleset/google.mrs',
        'path-in-bundle': 'geo/geosite/google.mrs',
      },
      google_ip: {
        ...ruleProviderCommonIpcidr,
        url: `${ruleSetBaseUrl}geoip/google.mrs`,
        path: './ruleset/google_ip.mrs',
        'path-in-bundle': 'geo/geoip/google.mrs',
      },
    },
    icon: `${iconBaseUrl}common/Google.svg`,
    rules: ['RULE-SET,google,Google'],
    ipRules: ['RULE-SET,google_ip,Google'],
  },
  {
    name: 'Telegram',
    baseOption: selectBaseOption,
    providers: {
      telegram: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/telegram.mrs`,
        path: './ruleset/telegram.mrs',
        'path-in-bundle': 'geo/geosite/telegram.mrs',
      },
      telegram_ip: {
        ...ruleProviderCommonIpcidr,
        url: `${ruleSetBaseUrl}geoip/telegram.mrs`,
        path: './ruleset/telegram_ip.mrs',
        'path-in-bundle': 'geo/geoip/telegram.mrs',
      },
    },
    icon: `${iconBaseUrl}common/Telegram.svg`,
    rules: ['RULE-SET,telegram,Telegram'],
    ipRules: ['RULE-SET,telegram_ip,Telegram'],
  },
  {
    name: 'GitHub',
    baseOption: selectBaseOption,
    providers: {
      github: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/github.mrs`,
        path: './ruleset/github.mrs',
        'path-in-bundle': 'geo/geosite/github.mrs',
      },
    },
    icon: `${iconBaseUrl}common/GitHub.svg`,
    rules: ['RULE-SET,github,GitHub'],
  },
  {
    name: 'Microsoft',
    baseOption: selectBaseOption,
    direct: true,
    providers: {
      microsoft: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/microsoft.mrs`,
        path: './ruleset/microsoft.mrs',
        'path-in-bundle': 'geo/geosite/microsoft.mrs',
      },
      microsoft_ip: {
        ...ruleProviderCommonIpcidr,
        url: `${ruleSetBaseUrl}geoip/microsoft.mrs`,
        path: './ruleset/microsoft_ip.mrs',
        'path-in-bundle': 'geo/geoip/microsoft.mrs',
      },
    },
    icon: `${iconBaseUrl}common/Microsoft.svg`,
    rules: ['RULE-SET,microsoft,Microsoft'],
    ipRules: ['RULE-SET,microsoft_ip,Microsoft'],
  },
  {
    name: 'Apple',
    baseOption: selectBaseOption,
    direct: true,
    providers: {
      apple: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/apple.mrs`,
        path: './ruleset/apple.mrs',
        'path-in-bundle': 'geo/geosite/apple.mrs',
      },
      apple_ip: {
        ...ruleProviderCommonIpcidr,
        url: `${ruleSetBaseUrl}geoip/apple.mrs`,
        path: './ruleset/apple_ip.mrs',
        'path-in-bundle': 'geo/geoip/apple.mrs',
      },
    },
    icon: `${iconBaseUrl}common/Apple.svg`,
    rules: ['RULE-SET,apple,Apple'],
    ipRules: ['RULE-SET,apple_ip,Apple'],
  },
  {
    name: 'Steam',
    baseOption: selectBaseOption,
    direct: true,
    providers: {
      steam: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/steam.mrs`,
        path: './ruleset/steam.mrs',
        'path-in-bundle': 'geo/geosite/steam.mrs',
      },
      steam_ip: {
        ...ruleProviderCommonIpcidr,
        url: `${ruleSetBaseUrl}geoip/steam.mrs`,
        path: './ruleset/steam_ip.mrs',
        'path-in-bundle': 'geo/geoip/steam.mrs',
      },
    },
    icon: `${iconBaseUrl}common/Steam.svg`,
    rules: ['RULE-SET,steam,Steam'],
    ipRules: ['RULE-SET,steam_ip,Steam'],
  },
  {
    name: 'TikTok',
    baseOption: selectBaseOption,
    defaultSelected: '日本',
    providers: {
      tiktok: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/tiktok.mrs`,
        path: './ruleset/tiktok.mrs',
        'path-in-bundle': 'geo/geosite/tiktok.mrs',
      },
      tiktok_ip: {
        ...ruleProviderCommonIpcidr,
        url: `${ruleSetBaseUrl}geoip/tiktok.mrs`,
        path: './ruleset/tiktok_ip.mrs',
        'path-in-bundle': 'geo/geoip/tiktok.mrs',
      },
    },
    icon: `${iconBaseUrl}common/TikTok.svg`,
    rules: ['RULE-SET,tiktok,TikTok'],
    ipRules: ['RULE-SET,tiktok_ip,TikTok'],
  },
  {
    name: 'Twitter',
    baseOption: selectBaseOption,
    providers: {
      twitter: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/twitter.mrs`,
        path: './ruleset/twitter.mrs',
        'path-in-bundle': 'geo/geosite/twitter.mrs',
      },
      twitter_ip: {
        ...ruleProviderCommonIpcidr,
        url: `${ruleSetBaseUrl}geoip/twitter.mrs`,
        path: './ruleset/twitter_ip.mrs',
        'path-in-bundle': 'geo/geoip/twitter.mrs',
      },
    },
    icon: `${iconBaseUrl}common/Twitter.svg`,
    rules: ['RULE-SET,twitter,Twitter'],
    ipRules: ['RULE-SET,twitter_ip,Twitter'],
  },
  {
    name: 'Meta',
    baseOption: selectBaseOption,
    providers: {
      meta: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/meta.mrs`,
        path: './ruleset/meta.mrs',
        'path-in-bundle': 'geo/geosite/meta.mrs',
      },
      facebook_ip: {
        ...ruleProviderCommonIpcidr,
        url: `${ruleSetBaseUrl}geoip/facebook.mrs`,
        path: './ruleset/facebook_ip.mrs',
        'path-in-bundle': 'geo/geoip/facebook.mrs',
      },
    },
    icon: `${iconBaseUrl}common/Meta.svg`,
    rules: ['RULE-SET,meta,Meta'],
    ipRules: ['RULE-SET,facebook_ip,Meta'],
  },
  {
    name: 'Line',
    baseOption: selectBaseOption,
    providers: {
      line: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/line.mrs`,
        path: './ruleset/line.mrs',
        'path-in-bundle': 'geo/geosite/line.mrs',
      },
    },
    icon: `${iconBaseUrl}common/Line.svg`,
    rules: ['RULE-SET,line,Line'],
  },
  {
    name: 'Netflix',
    baseOption: selectBaseOption,
    providers: {
      netflix: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/netflix.mrs`,
        path: './ruleset/netflix.mrs',
        'path-in-bundle': 'geo/geosite/netflix.mrs',
      },
      netflix_ip: {
        ...ruleProviderCommonIpcidr,
        url: `${ruleSetBaseUrl}geoip/netflix.mrs`,
        path: './ruleset/netflix_ip.mrs',
        'path-in-bundle': 'geo/geoip/netflix.mrs',
      },
    },
    icon: `${iconBaseUrl}common/Netflix.svg`,
    rules: ['RULE-SET,netflix,Netflix'],
    ipRules: ['RULE-SET,netflix_ip,Netflix'],
  },
  {
    name: 'Emby',
    baseOption: selectBaseOption,
    direct: true,
    providers: {
      emby: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/category-emby.mrs`,
        path: './ruleset/emby.mrs',
        'path-in-bundle': 'geo/geosite/category-emby.mrs',
      },
    },
    icon: `${iconBaseUrl}common/Emby.svg`,
    rules: ['RULE-SET,emby,Emby'],
  },
  {
    name: 'PikPak',
    baseOption: selectBaseOption,
    direct: true,
    providers: {
      pikpak: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/pikpak.mrs`,
        path: './ruleset/pikpak.mrs',
        'path-in-bundle': 'geo/geosite/pikpak.mrs',
      },
    },
    icon: `${iconBaseUrl}common/PikPak.svg`,
    rules: ['RULE-SET,pikpak,PikPak'],
  },
  {
    name: 'Spotify',
    baseOption: selectBaseOption,
    direct: true,
    providers: {
      spotify: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/spotify.mrs`,
        path: './ruleset/spotify.mrs',
        'path-in-bundle': 'geo/geosite/spotify.mrs',
      },
      spotify_ip: {
        ...ruleProviderCommonIpcidr,
        url: `${ruleSetBaseUrl}geoip/spotify.mrs`,
        path: './ruleset/spotify_ip.mrs',
        'path-in-bundle': 'geo/geoip/spotify.mrs',
      },
    },
    icon: `${iconBaseUrl}common/Spotify.svg`,
    rules: ['RULE-SET,spotify,Spotify'],
    ipRules: ['RULE-SET,spotify_ip,Spotify'],
  },
  {
    name: 'PayPal',
    baseOption: selectBaseOption,
    defaultSelected: '美国',
    providers: {
      paypal: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/paypal.mrs`,
        path: './ruleset/paypal.mrs',
        'path-in-bundle': 'geo/geosite/paypal.mrs',
      },
    },
    icon: `${iconBaseUrl}common/PayPal.svg`,
    rules: ['RULE-SET,paypal,PayPal'],
  },
  {
    name: 'Patreon',
    baseOption: selectBaseOption,
    defaultSelected: '香港',
    providers: {
      patreon: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/patreon.mrs`,
        path: './ruleset/patreon.mrs',
        'path-in-bundle': 'geo/geosite/patreon.mrs',
      },
    },
    icon: `${iconBaseUrl}common/Patreon.svg`,
    rules: ['RULE-SET,patreon,Patreon'],
  },
  {
    name: 'EHentai',
    baseOption: selectBaseOption,
    direct: true,
    defaultSelected: '美国',
    providers: {
      ehentai: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/ehentai.mrs`,
        path: './ruleset/ehentai.mrs',
        'path-in-bundle': 'geo/geosite/ehentai.mrs',
      },
    },
    icon: `${iconBaseUrl}common/EHentai.svg`,
    rules: ['RULE-SET,ehentai,EHentai'],
  },
  {
    name: 'Crypto',
    baseOption: selectBaseOption,
    defaultSelected: '日本',
    providers: {
      cryptocurrency: {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/category-cryptocurrency.mrs`,
        path: './ruleset/cryptocurrency.mrs',
        'path-in-bundle': 'geo/geosite/category-cryptocurrency.mrs',
      },
    },
    icon: `${iconBaseUrl}common/Bitcoin.svg`,
    rules: ['RULE-SET,cryptocurrency,Crypto'],
  },
  {
    name: 'AdBlock',
    baseOption: selectBaseOption,
    reject: true,
    priority: true,
    providers: {
      'category-ads': {
        ...ruleProviderCommonDomain,
        url: `${ruleSetBaseUrl}geosite/category-ads.mrs`,
        path: './ruleset/category-ads.mrs',
        'path-in-bundle': 'geo/geosite/category-ads.mrs',
      },
    },
    icon: `${iconBaseUrl}common/AdBlock.svg`,
    rules: ['RULE-SET,category-ads,AdBlock'],
  },
];

/**
 * 适配 Bettbox 策略组开关
 * 声明哪些开关属于策略组：基础策略组 + 全部分流策略组。
 */
Compatible_With_Bettbox.policyGroupOptions = serviceConfigs.map((svc) => svc.name);

const customRoutes = typeof bettboxRoutes !== 'undefined' && Array.isArray(bettboxRoutes) ? bettboxRoutes : [];
const groupOrder = typeof bettboxOrder !== 'undefined' && Array.isArray(bettboxOrder) ? bettboxOrder : [];

// 落地节点配置由 ClaudeGuard 图形界面（Bettbox 连接器 -> 5 槽位链式落地）自动注入生成；未填写或未启用的占位槽位将自动跳过。
const landingTemplates = /*__CLAUDEGUARD_LANDING_TEMPLATES__*/ [
  { name: '落地A', group: '链式落地A', slot: 'A', enabled: false, server: '127.0.0.1', port: 443, username: 'REPLACE_ME', password: 'REPLACE_ME', udp: true },
  { name: '落地B', group: '链式落地B', slot: 'B', enabled: false, server: '127.0.0.1', port: 443, username: 'REPLACE_ME', password: 'REPLACE_ME', udp: true },
  { name: '落地C', group: '链式落地C', slot: 'C', enabled: false, server: '127.0.0.1', port: 443, username: 'REPLACE_ME', password: 'REPLACE_ME', udp: true },
  { name: '落地D', group: '链式落地D', slot: 'D', enabled: false, server: '127.0.0.1', port: 443, username: 'REPLACE_ME', password: 'REPLACE_ME', udp: true },
  { name: '落地E', group: '链式落地E', slot: 'E', enabled: false, server: '127.0.0.1', port: 443, username: 'REPLACE_ME', password: 'REPLACE_ME', udp: true },
] /*__END_CLAUDEGUARD_LANDING_TEMPLATES__*/;

function isActiveLandingTemplate(template) {
  if (!template || template.enabled === false) return false;
  const server = String(template.server ?? '').trim();
  const serverLow = server.toLowerCase();
  const username = String(template.username ?? '').trim();
  const port = Number(template.port ?? 0);
  if (
    !server ||
    server === '127.0.0.1' ||
    server === '0.0.0.0' ||
    server === '::1' ||
    serverLow === 'localhost' ||
    serverLow === 'replace_me' ||
    serverLow === 'example.com' ||
    serverLow === '你的ip'
  ) {
    return false;
  }
  if (!Number.isInteger(port) || port <= 0 || port > 65535) return false;
  if (username.toUpperCase() === 'REPLACE_ME') return false;
  return Boolean(String(template.name ?? '').trim());
}

// 首个启用槽位是固定出口，无效时拒绝连接，禁止自动跳到其他住宅 IP。
const fixedLandingTemplate = landingTemplates.find((template) => template && template.enabled !== false);
const aiProtectionEnabled = () => ruleOptionsEnable.AI || Boolean(fixedLandingTemplate);
const landingReservedNames = new Set([
  'GLOBAL', 'DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'PASS-RULE', 'COMPATIBLE',
  '默认代理', '直连', '其他节点', '其他节点-自动选择',
  ...serviceConfigs.map((svc) => svc.name),
  ...allRegionDefinitions.flatMap((region) => [region.name, `${region.name}-自动选择`]),
  ...directProxies.map((proxy) => proxy.name),
  ...landingTemplates.flatMap((template) =>
    [...allRegionDefinitions.map((region) => region.name), '其他节点'].map((name) => `${name}-${template.slot}`)),
]);
function hasSafeLandingNames(template) {
  const names = [template.name, template.group];
  if (names.some((name) => typeof name !== 'string' || !name.trim() || landingReservedNames.has(name))) return false;
  if (template.name === template.group) return false;
  return !landingTemplates.some((other) => other !== template && other.enabled !== false &&
    (other.slot === template.slot || names.includes(other.name) || names.includes(other.group)));
}
const activeLandingTemplates = landingTemplates.filter((template) =>
  isActiveLandingTemplate(template) && hasSafeLandingNames(template));

const builtInReservedNames = [
  'GLOBAL',
  'DIRECT',
  'REJECT',
  'REJECT-DROP',
  'PASS',
  'PASS-RULE',
  'COMPATIBLE',
  '默认代理',
  '直连',
  '其他节点',
  '其他节点-自动选择',
  ...serviceConfigs.map((svc) => svc.name),
  ...allRegionDefinitions.flatMap((region) => [region.name, `${region.name}-自动选择`]),
  ...directProxies.map((p) => p.name),
  ...landingTemplates.map((template) => template.name),
  ...landingTemplates.map((template) => template.group),
  ...landingTemplates.flatMap((template) =>
    [...allRegionDefinitions.map((region) => region.name), '其他节点'].map((name) => `${name}-${template.slot}`),
  ),
];

const invisibleCharsRegex =
  /[\p{Default_Ignorable_Code_Point}--[\u200C\u200D\uFE00-\uFE0F\u{E0020}-\u{E007F}\u{E0100}-\u{E01EF}]]/gv;

function toMatchableName(name) {
  return typeof name === 'string' ? name.replace(invisibleCharsRegex, '') : name;
}

const regionMatchCache = new Map();
function getMatchedRegions(proxyName) {
  if (regionMatchCache.has(proxyName)) {
    return regionMatchCache.get(proxyName);
  }

  const matchableName = toMatchableName(proxyName);
  const regions = allRegionDefinitions.filter((region) => region.regex.test(matchableName));
  regionMatchCache.set(proxyName, regions);

  return regions;
}

const userNodeNames =
  typeof bettboxNodeNames !== 'undefined' && Array.isArray(bettboxNodeNames)
    ? bettboxNodeNames.filter((name) => typeof name === 'string' && name)
    : [];

Compatible_With_Bettbox.nodeRegions = Object.fromEntries(
  userNodeNames.map((name) => [
    name,
    getMatchedRegions(name)
      .filter((region) => activeRegionDefinitions.includes(region))
      .map((region) => region.name),
  ]),
);

const flagRegex = /\p{RGI_Emoji_Flag_Sequence}/v;
function normalizeProxyName(proxy) {
  const originalName = proxy.name;

  const flag = originalName.match(flagRegex)?.[0];

  const nameWithoutFlag = (flag ? originalName.replace(flag, '') : originalName).replace(/\s+/g, ' ').trim();

  const matchedRegions = getMatchedRegions(originalName);

  const regionFlag = flag || matchedRegions.find((region) => region.flag)?.flag;

  const normalizedName = regionFlag
    ? (nameWithoutFlag ? `${regionFlag} ${nameWithoutFlag}` : regionFlag)
    : nameWithoutFlag;

  if (normalizedName !== originalName) {
    regionMatchCache.set(normalizedName, matchedRegions);
  }

  return normalizedName === originalName ? proxy : { ...proxy, name: normalizedName };
}

function resolveDialerTarget(target, renameMap, proxyNames, groupMembers) {
  const seen = new Set();
  let current = target;
  while (!seen.has(current)) {
    seen.add(current);
    if (renameMap.has(current)) return renameMap.get(current);
    if (proxyNames.has(current)) return current;
    const members = groupMembers.get(current);
    if (members?.length !== 1) return null;
    current = members[0];
  }
  return null;
}

function fixDialerProxy(proxy, renameMap, proxyNames, groupMembers) {
  if (proxy['dialer-proxy'] == null || proxy['dialer-proxy'] === '') return proxy;
  const target = resolveDialerTarget(String(proxy['dialer-proxy']), renameMap, proxyNames, groupMembers);
  if (target === null) return null;
  return target === proxy['dialer-proxy'] ? proxy : { ...proxy, 'dialer-proxy': target };
}

function filterAndNormalizeProxies(config) {
  regionMatchCache.clear();

  const filterLowRateProxiesEnabled = ruleOptionsEnable.过滤低倍率节点;
  const filterHighRateProxiesEnabled = ruleOptionsEnable.过滤高倍率节点;
  const filterNonRegionProxiesEnabled = ruleOptionsEnable.过滤非地区节点;

  const lowRateRegex = filterLowRateProxiesEnabled
    ? rateRegionDefinitions.find((r) => r.name === lowRateRegionName)?.regex
    : null;
  const highRateRegex = filterHighRateProxiesEnabled
    ? rateRegionDefinitions.find((r) => r.name === highRateRegionName)?.regex
    : null;

  const originalProxies = (Array.isArray(config.proxies) ? config.proxies : [])
    .filter((proxy) => proxy && typeof proxy === 'object' && proxy.name != null)
    .map((proxy) => (typeof proxy.name === 'string' ? proxy : { ...proxy, name: String(proxy.name) }));

  const filteredRawProxies = originalProxies.filter((proxy) => {
    const type = String(proxy.type ?? '').toLowerCase();
    if (type === 'direct' || type === 'reject' || type === 'rematch') return false;

    const matchableName = toMatchableName(proxy.name);

    if (lowRateRegex?.test(matchableName) || highRateRegex?.test(matchableName)) return false;

    if (!filterNonRegionProxiesEnabled) return true;

    const isRegionProxy = getMatchedRegions(proxy.name).some((region) => activeRegionDefinitions.includes(region));

    return isRegionProxy || !excludeFilter.test(matchableName);
  });

  const reservedProxyNames = new Set([
    ...builtInReservedNames,
    ...customRoutes
      .filter((route) => route && typeof route.name === 'string' && Array.isArray(route.sets) && route.sets.length > 0)
      .map((route) => route.name),
  ]);
  const renameMap = new Map();
  const normalizedProxies = [];
  const rawNames = new Set();
  const proxyNames = new Set();

  for (const rawProxy of filteredRawProxies) {
    if (rawNames.has(rawProxy.name)) continue;
    rawNames.add(rawProxy.name);

    let normalized = normalizeProxyName(rawProxy);
    const baseName = normalized.name || '节点';
    let candidate = baseName;
    if (proxyNames.has(candidate) || reservedProxyNames.has(candidate)) {
      let index = 2;
      while (proxyNames.has(`${baseName} ${index}`) || reservedProxyNames.has(`${baseName} ${index}`)) index++;
      candidate = `${baseName} ${index}`;
    }
    if (candidate !== normalized.name) {
      regionMatchCache.set(candidate, getMatchedRegions(rawProxy.name));
      normalized = { ...normalized, name: candidate };
    }
    if (normalized.name !== rawProxy.name) {
      renameMap.set(rawProxy.name, normalized.name);
    }
    proxyNames.add(normalized.name);
    normalizedProxies.push(normalized);
  }

  const groupMembers = new Map(
    (Array.isArray(config['proxy-groups']) ? config['proxy-groups'] : [])
      .filter((group) => group && group.name != null && Array.isArray(group.proxies))
      .map((group) => [String(group.name), group.proxies.map(String)]),
  );
  let filteredProxies = normalizedProxies
    .map((proxy) => fixDialerProxy(proxy, renameMap, proxyNames, groupMembers))
    .filter(Boolean);
  for (; ;) {
    const names = new Set(filteredProxies.map((proxy) => proxy.name));
    const next = filteredProxies.filter((proxy) => !proxy['dialer-proxy'] || names.has(proxy['dialer-proxy']));
    if (next.length === filteredProxies.length) break;
    filteredProxies = next;
  }

  if (!filteredProxies.length) {
    throw new Error('配置文件中未找到任何代理节点');
  }

  if (ruleOptionsEnable.优先连接IPv6节点) {
    return filteredProxies.map((proxy) =>
      proxy['ip-version'] === 'ipv6-prefer' ? proxy : { ...proxy, 'ip-version': 'ipv6-prefer' },
    );
  }

  return filteredProxies;
}

function createRegionGroup(name, icon, proxies, userNodes) {
  const generateRegionAutoSelectEnabled = ruleOptionsEnable.生成地区自动选择组 || ruleOptionsEnable.隐藏地区手动选择组;
  const hideManualSelectGroupEnabled = ruleOptionsEnable.隐藏地区手动选择组;
  const region = userNodes ? { 'x-region': name } : {};
  const regionNodes = userNodes?.length ? { 'x-region-nodes': userNodes } : {};

  if (generateRegionAutoSelectEnabled) {
    const urlTestName = `${name}-自动选择`;
    return [
      {
        ...urlTestBaseOption,
        name: urlTestName,
        ...region,
        proxies,
      },
      {
        ...selectBaseOption,
        name,
        icon,
        ...region,
        ...regionNodes,
        proxies: [urlTestName, ...proxies],
        hidden: hideManualSelectGroupEnabled,
      },
    ];
  }
  return [
    {
      ...selectBaseOption,
      name,
      icon,
      ...region,
      ...regionNodes,
      proxies,
      hidden: hideManualSelectGroupEnabled,
    },
  ];
}

function buildRegionGroups(filteredProxies) {
  const generateRateGroupEnabled = ruleOptionsEnable.生成高低倍率组;

  const regionGroups = Object.fromEntries(allRegionDefinitions.map(({ name }) => [name, []]));
  const otherProxies = [];

  for (const proxy of filteredProxies) {
    const matchedRegions = getMatchedRegions(proxy.name);
    const isRegionProxy = matchedRegions.some((region) => activeRegionDefinitions.includes(region));

    for (const region of matchedRegions) {
      regionGroups[region.name].push(proxy.name);
    }

    if (!isRegionProxy) {
      otherProxies.push(proxy.name);
    }
  }

  const generatedRegionGroups = sortByGroupOrder(allRegionDefinitions)
    .filter((r) => regionGroups[r.name].length > 0 && (generateRateGroupEnabled || !rateRegionDefinitions.includes(r)))
    .flatMap((r) =>
      createRegionGroup(
        r.name,
        r.icon,
        regionGroups[r.name],
        activeRegionDefinitions.includes(r)
          ? userNodeNames.filter((name) => Compatible_With_Bettbox.nodeRegions[name].includes(r.name))
          : undefined,
      ),
    );

  if (otherProxies.length > 0) {
    generatedRegionGroups.push(...createRegionGroup('其他节点', `${iconBaseUrl}common/WorldMap.svg`, otherProxies));
  }

  return generatedRegionGroups;
}

function buildSlotRegionGroups(generatedRegionGroups) {
  if (ruleOptionsEnable.生成链式落地节点与分组 === false || activeLandingTemplates.length === 0) {
    return { slotGroups: [], slotNamesBySlot: new Map() };
  }

  const regionNames = new Set(activeRegionDefinitions.map((region) => region.name));
  const baseGroups = generatedRegionGroups
    .filter((group) => group.type === 'select')
    .filter((group) => {
      const base = group.name.replace(/-自动选择$/, '');
      return base === '其他节点' || regionNames.has(base);
    });

  const slotGroups = [];
  const slotNamesBySlot = new Map();
  for (const template of activeLandingTemplates) {
    const slotNames = [];
    for (const group of baseGroups) {
      const slotName = `${group.name}-${template.slot}`;
      slotGroups.push({
        ...selectBaseOption,
        name: slotName,
        icon: group.icon,
        hidden: true,
        proxies: [...group.proxies],
      });
      slotNames.push(slotName);
    }
    slotNamesBySlot.set(template.slot, slotNames);
  }
  return { slotGroups, slotNamesBySlot };
}

function buildLandingChains(slotNamesBySlot, filteredProxies) {
  if (ruleOptionsEnable.生成链式落地节点与分组 === false || activeLandingTemplates.length === 0) {
    return { landingProxies: [], landingGroups: [] };
  }

  const landingProxies = [];
  const landingGroups = [];
  for (const template of activeLandingTemplates) {
    const slotNames = slotNamesBySlot.get(template.slot) || [];
    const poolMembers = slotNames.length > 0 ? [...slotNames] : filteredProxies.map((proxy) => proxy.name);
    if (poolMembers.length === 0) continue;

    const usSlotName = `美国-${template.slot}`;
    landingGroups.push({
      ...selectBaseOption,
      name: template.group,
      icon: `${iconBaseUrl}common/Proxy.svg`,
      proxies: [...poolMembers],
      ...(poolMembers.includes(usSlotName) && { 'default-selected': usSlotName }),
    });
    const landingProxy = {
      name: template.name,
      type: 'socks5',
      server: template.server,
      port: template.port,
      udp: template.udp !== false,
      'dialer-proxy': template.group,
    };
    if (template.username) {
      landingProxy.username = template.username;
    }
    if (template.password) {
      landingProxy.password = template.password;
    }
    landingProxies.push(landingProxy);
  }
  return { landingProxies, landingGroups };
}

function insertRegionSlotGroups(orderedGroups, generatedRegionGroups, slotGroups) {
  if (slotGroups.length === 0) return orderedGroups;
  const anchorName = generatedRegionGroups.length > 0 ? generatedRegionGroups[generatedRegionGroups.length - 1].name : null;
  const anchorIndex = orderedGroups.findIndex((group) => group.name === anchorName);
  if (anchorIndex < 0) return [...orderedGroups, ...slotGroups];
  return [...orderedGroups.slice(0, anchorIndex + 1), ...slotGroups, ...orderedGroups.slice(anchorIndex + 1)];
}

function attachLandingNodes(orderedGroups, landingProxies, landingGroups, regionGroupNames) {
  // 仅保留固定住宅节点。生成关闭、配置无效或节点缺失时保持 AI 组并显式 REJECT。
  if (fixedLandingTemplate) {
    const fixedProxy = landingProxies.find((proxy) => proxy.name === fixedLandingTemplate.name &&
      proxy['dialer-proxy'] === fixedLandingTemplate.group);
    const target = fixedProxy ? fixedProxy.name : 'REJECT';
    for (const group of orderedGroups) {
      if (group.name !== 'AI') continue;
      group.proxies = [target];
      group['default-selected'] = target;
      group['empty-fallback'] = 'REJECT';
    }
  }
  if (landingProxies.length === 0) return orderedGroups;
  const skip = new Set([...landingGroups.map((group) => group.name), ...regionGroupNames]);
  const landingNames = landingProxies.map((proxy) => proxy.name);
  for (const group of orderedGroups) {
    if (group.type !== 'select' || skip.has(group.name)) continue;
    const missing = landingNames.filter((name) => !group.proxies.includes(name));
    if (group.name !== 'AI' || !fixedLandingTemplate) {
      group.proxies = [...group.proxies, ...missing];
    }
  }
  return orderedGroups;
}

function buildCustomServices(reservedNames) {
  const knownProviders = { ...baseRuleProviders };
  for (const svc of serviceConfigs) Object.assign(knownProviders, svc.providers || {});
  const providerByUrl = new Map(Object.entries(knownProviders).map(([name, provider]) => [provider.url, name]));
  const services = [];

  for (const route of customRoutes) {
    if (!route || typeof route.name !== 'string' || reservedNames.has(route.name) || !Array.isArray(route.sets)) continue;

    const providers = {};
    const rules = [];
    const ipRules = [];
    for (const set of route.sets) {
      if (!set || typeof set.tag !== 'string') continue;

      const ipcidr = set.type === 'geoip';
      const kind = ipcidr ? 'geoip' : 'geosite';
      const bundled = typeof set.url !== 'string';
      const url = bundled ? `${ruleSetBaseUrl}${kind}/${set.tag}.mrs` : set.url;
      const format = !bundled && ['yaml', 'text'].includes(set.format) ? set.format : 'mrs';
      const ext = format === 'text' ? 'list' : format;
      let providerName = providerByUrl.get(url);
      if (!providerName) {
        providerName = ipcidr ? `${set.tag}_ip` : set.tag;
        while (knownProviders[providerName]) providerName = `${providerName}_`;
        knownProviders[providerName] = {
          ...(ipcidr ? ruleProviderCommonIpcidr : ruleProviderCommonDomain),
          url,
          format,
          path: `./ruleset/${kind}/${set.tag}.${ext}`,
          ...(bundled && { 'path-in-bundle': `geo/${kind}/${set.tag}.mrs` }),
        };
        providerByUrl.set(url, providerName);
      }
      providers[providerName] = knownProviders[providerName];
      (ipcidr ? ipRules : rules).push(`RULE-SET,${providerName},${route.name}`);
    }
    if (!rules.length && !ipRules.length) continue;

    reservedNames.add(route.name);
    const reject = route.target === 'REJECT';
    services.push({
      name: route.name,
      baseOption: selectBaseOption,
      custom: true,
      direct: true,
      reject,
      ...(!reject && typeof route.target === 'string' && { defaultSelected: route.target }),
      ...(typeof route.icon === 'string' && route.icon && { icon: route.icon }),
      providers,
      rules,
      ipRules,
    });
  }

  return services;
}

function sortByGroupOrder(services) {
  if (!groupOrder.length) return services;

  const rank = new Map(groupOrder.map((name, index) => [name, index]));
  let last = -1;
  return services
    .map((svc, index) => {
      const order = rank.get(svc.name) ?? rank.get(svc.name.replace(/-自动选择$/, ''));
      if (order !== undefined) last = order;
      return { svc, index, key: order !== undefined ? order : last + 0.5 };
    })
    .sort((a, b) => a.key - b.key || a.index - b.index)
    .map((entry) => entry.svc);
}

function buildFunctionalGroups(filteredProxies, generatedRegionGroups) {
  const minimalModeEnabled = ruleOptionsEnable.极简国内外分流模式;
  const addAllNodesToServiceGroupsEnabled = ruleOptionsEnable.分流组添加所有节点;
  const hideManualSelectGroupEnabled = ruleOptionsEnable.隐藏地区手动选择组;

  const functionalGroups = [];
  const functionalRules = [];
  const functionalIpRules = [];
  const priorityRules = [];
  const dnsPolicyGroups = [];
  const finalRuleProviders = { ...baseRuleProviders };

  const allProxiesNames = filteredProxies.map((p) => p.name);
  const groupNamesOfSelect = generatedRegionGroups.filter((g) => g.type === 'select').map((g) => g.name);
  const baseGroupNames = baseGroups.filter((g) => ruleOptionsEnable[g.name]).map((g) => g.name);

  if (minimalModeEnabled) {
    const autoSelectGroupEnabled = ruleOptionsEnable.自动选择;

    const adBlockService = ruleOptionsEnable.AdBlock ? serviceConfigs.find((svc) => svc.priority) : null;
    const adBlockGroup = adBlockService && {
      ...adBlockService.baseOption,
      name: adBlockService.name,
      icon: adBlockService.icon,
      proxies: [...rejectGroupProxies],
    };
    if (adBlockService) {
      priorityRules.push(...adBlockService.rules);
      Object.assign(finalRuleProviders, adBlockService.providers);
    }

    const defaultGroup = {
      ...selectBaseOption,
      name: '默认代理',
      proxies: [...allProxiesNames, ...(autoSelectGroupEnabled ? ['自动选择'] : [])],
      icon: `${iconBaseUrl}common/Proxy.svg`,
    };

    const autoSelectGroup = {
      ...urlTestBaseOption,
      name: '自动选择',
      proxies: allProxiesNames,
      hidden: true,
    };

    const directGroup = {
      ...selectBaseOption,
      name: '直连',
      url: directTestUrl,
      'default-selected': '🇨🇳 直连 | IPv4优先',
      proxies: directProxies.map((p) => p.name),
      icon: `${iconBaseUrl}flag/China.svg`,
      hidden: true,
    };

    const aiService = aiProtectionEnabled() ? serviceConfigs.find((svc) => svc.name === 'AI') : null;
    if (aiService) Object.assign(finalRuleProviders, aiService.providers);
    return {
      orderedGroups: [
        defaultGroup,
        ...(aiService ? [{ ...aiService.baseOption, name: 'AI', icon: aiService.icon, proxies: ['默认代理'] }] : []),
        ...(autoSelectGroupEnabled ? [autoSelectGroup] : []),
        ...(adBlockGroup ? [adBlockGroup] : []),
        directGroup,
      ],
      functionalRules: aiService ? [...aiService.rules] : [],
      functionalIpRules: aiService ? [...aiService.ipRules] : [],
      priorityRules,
      dnsPolicyGroups: aiService ? [['ai', 'AI']] : [],
      finalRuleProviders,
    };
  }

  functionalGroups.push({
    ...selectBaseOption,
    name: '默认代理',
    proxies: [...groupNamesOfSelect, ...baseGroupNames],
    icon: `${iconBaseUrl}common/Proxy.svg`,
  });

  const reservedNames = new Set([
    ...builtInReservedNames,
    ...allProxiesNames,
  ]);
  const services = [...serviceConfigs];
  const anchorIndex = services.findIndex((svc) => svc.name === 'AdBlock');
  services.splice(anchorIndex < 0 ? services.length : anchorIndex, 0, ...buildCustomServices(reservedNames));

  for (const svc of sortByGroupOrder(services)) {
    if (!svc.custom && !(svc.name === 'AI' ? aiProtectionEnabled() : ruleOptionsEnable[svc.name])) continue;

    (svc.priority ? priorityRules : functionalRules).push(...(svc.rules || []));
    functionalIpRules.push(...(svc.ipRules || []));
    Object.assign(finalRuleProviders, svc.providers || {});

    let groupProxies = [];
    if (svc.includeAll) {
      groupProxies = [...allProxiesNames];
    } else if (svc.reject) {
      groupProxies = [...rejectGroupProxies];
    } else {
      groupProxies = !addAllNodesToServiceGroupsEnabled
        ? ['默认代理', ...baseGroupNames, ...groupNamesOfSelect, ...(svc.direct ? ['直连'] : [])]
        : [
          '默认代理',
          ...baseGroupNames,
          ...groupNamesOfSelect,
          ...allProxiesNames,
          ...(svc.direct ? ['直连'] : []),
        ];
    }

    const selected =
      svc.defaultSelected !== undefined && (!svc.custom || groupProxies.includes(svc.defaultSelected))
        ? svc.defaultSelected
        : undefined;
    if (!svc.reject && !svc.direct) {
      for (const rule of svc.rules || []) if (rule.startsWith('RULE-SET,')) dnsPolicyGroups.push([rule.split(',')[1], svc.name]);
    }
    functionalGroups.push({
      ...svc.baseOption,
      name: svc.name,
      ...(svc.icon && { icon: svc.icon }),
      proxies: groupProxies,
      ...(selected !== undefined && { 'default-selected': selected }),
    });
  }

  const directGroup = {
    ...selectBaseOption,
    name: '直连',
    url: directTestUrl,
    'default-selected': '🇨🇳 直连 | IPv4优先',
    proxies: directProxies.map((p) => p.name),
    icon: `${iconBaseUrl}flag/China.svg`,
    hidden: hideManualSelectGroupEnabled,
  };

  const [defaultGroup, ...serviceGroups] = functionalGroups;
  const orderedGroups = [
    defaultGroup,
    ...sortByGroupOrder([
      ...serviceGroups,
      directGroup,
      ...generatedRegionGroups,
    ]),
  ];

  return {
    orderedGroups,
    functionalRules,
    functionalIpRules,
    priorityRules,
    dnsPolicyGroups,
    finalRuleProviders,
  };
}

const commonDnsList = [
  '223.5.5.5', '223.6.6.6', '2400:3200::1', '2400:3200:baba::1', 'alidns',
  '119.29.29.29', '119.28.28.28', '182.254.116.116', '182.254.118.118', '1.12.12.12', '120.53.53.53',
  '2402:4e00::', 'doh.pub', 'dot.pub', 'dns.pub', 'dnspod',
  '114.114.114.114', '114.114.115.115', '114.114.114.119', '114.114.115.119', '114.114.114.110', '114.114.115.110',
  '180.76.76.76', '2400:da00::6666', 'dns.baidu',
  '1.2.4.8', '210.2.4.8', '2001:dc7:1000::1', 'cnnic',
  '101.226.4.6', '218.30.118.6', '123.125.81.6', '140.207.198.6', '2400:8800:1::6', '2400:8800:2::6',
  'doh.360', 'dot.360', 'dns.360',
  '180.184.1.1', '180.184.2.2',
  '117.50.11.11', '117.50.22.22', '52.80.66.66', '117.50.10.10', '52.80.52.52', '117.50.60.30', '52.80.60.30', 'onedns.net',
  '101.6.6.6', '2001:da8::666',
  '240c::6666', '240c::6644',
  '202.141.162.123', '202.141.178.13',
  '1.1.1.1', '1.0.0.1', '1.1.1.2', '1.0.0.2', '1.1.1.3', '1.0.0.3',
  '2606:4700:4700::1111', '2606:4700:4700::1001', '2606:4700:4700::1112', '2606:4700:4700::1002',
  '2606:4700:4700::1113', '2606:4700:4700::1003', 'dns.cloudflare', 'cloudflare-dns', 'one.one.one.one',
  '8.8.8.8', '8.8.4.4', '2001:4860:4860::8888', '2001:4860:4860::8844', 'dns.google',
  '9.9.9.9', '9.9.9.10', '9.9.9.11', '149.112.112.112', '149.112.112.10', '149.112.112.11', '2620:fe::fe', '2620:fe::9', 'quad9',
  '208.67.222.222', '208.67.220.220', '208.67.222.123', '208.67.220.123',
  '2620:119:35::35', '2620:119:53::53', '2620:119:35::123', '2620:119:53::123', 'opendns',
  '94.140.14.14', '94.140.15.15', '94.140.14.15', '94.140.15.16',
  '2a10:50c0::ad1:ff', '2a10:50c0::ad2:ff', '2a10:50c0::bad1:ff', '2a10:50c0::bad2:ff', 'adguard',
  '76.76.2.0', '76.76.10.0', '76.76.19.19', '76.223.122.150',
  '185.228.168.9', '185.228.169.9', '185.228.168.10', '185.228.169.11', '185.228.168.168', '185.228.169.168',
  '2a0d:2a00:1::2', '2a0d:2a00:2::2',
  '77.88.8.8', '77.88.8.1', '2a02:6b8::feed:0ff', '2a02:6b8:0:1::feed:0ff',
  '156.154.70.1', '156.154.71.1', '156.154.70.2', '156.154.71.2', '2610:a1:1018::1', '2610:a1:1019::1',
  '194.242.2.2', '2a07:e340::2',
  '74.82.42.42', '2001:470:20::2',
  'nextdns', 'dns.apple',
];

const commonDnsIps = new Set(commonDnsList.filter(isIpAddress));
const commonDnsKeywords = commonDnsList.filter((dns) => !isIpAddress(dns));

function dnsHost(dns) {
  let host = dns.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').split(/[/?#]/, 1)[0];
  host = host.slice(host.lastIndexOf('@') + 1);
  const bracketed = host.match(/^\[([^\]]*)\]/);
  if (bracketed) return bracketed[1];
  return host.indexOf(':') === host.lastIndexOf(':') ? host.split(':')[0] : host;
}

const chinaDNS = ['223.6.6.6#DIRECT', '119.29.29.29#DIRECT'];
const douyinDNS = ['180.184.1.1#DIRECT', '180.184.2.2#DIRECT'];
const policyDNS = (group) => [
  `https://cloudflare-dns.com/dns-query#${group}`,
  `https://dns.google/dns-query#${group}`,
];
const foreignDNS = policyDNS('默认代理');
const defaultDNS = ['114.114.114.114#DIRECT', '119.29.29.29#DIRECT'];
const proxyServerDNS = [
  'https://223.5.5.5/dns-query#DIRECT',
  'https://doh.pub/dns-query#DIRECT',
];

function hostSpecificity(pattern) {
  if (pattern.startsWith('+.')) return 2;
  if (pattern.startsWith('.')) return 1;
  if (pattern.includes('*')) return 0;
  return 3;
}

function matchDomainPattern(pattern, domains) {
  pattern = pattern.toLowerCase();

  if (!pattern.includes('*') && !pattern.startsWith('+.') && !pattern.startsWith('.')) {
    return typeof domains === 'string'
      ? domains.toLowerCase() === pattern
      : [...domains].some((d) => d.toLowerCase() === pattern);
  }

  const domainList = typeof domains === 'string' ? [domains.toLowerCase()] : [...domains].map((d) => d.toLowerCase());

  if (pattern.startsWith('+.')) {
    const suffix = pattern.slice(2);
    return domainList.some((domain) => domain === suffix || domain.endsWith(`.${suffix}`));
  }

  if (pattern.startsWith('.')) {
    const suffix = pattern.slice(1);
    return domainList.some((domain) => domain !== suffix && domain.endsWith(`.${suffix}`));
  }

  const patternParts = pattern.split('.');
  return domainList.some((domain) => {
    const domainParts = domain.split('.');
    return (
      patternParts.length === domainParts.length &&
      patternParts.every((part, index) => part === '*' || part === domainParts[index])
    );
  });
}

function createDomainMatcher(domains) {
  const exact = new Set();
  const suffixes = new Set();
  const properSuffixes = new Set();
  const splitDomains = [];

  for (const raw of domains) {
    const domain = raw.toLowerCase();
    if (exact.has(domain)) continue;
    exact.add(domain);
    const parts = domain.split('.');
    splitDomains.push(parts);
    suffixes.add(domain);
    for (let i = 1; i < parts.length; i++) {
      const suffix = parts.slice(i).join('.');
      suffixes.add(suffix);
      properSuffixes.add(suffix);
    }
  }

  let wildcardIndex = null;
  const candidatesOf = (key) => {
    if (!wildcardIndex) {
      wildcardIndex = new Map();
      for (const parts of splitDomains) {
        for (let i = 0; i <= parts.length; i++) {
          const indexKey = `${parts.length}:${parts.slice(i).join('.')}`;
          const list = wildcardIndex.get(indexKey);
          if (list) list.push(parts);
          else wildcardIndex.set(indexKey, [parts]);
        }
      }
    }
    return wildcardIndex.get(key) || [];
  };

  return (rawPattern) => {
    const pattern = String(rawPattern).toLowerCase();
    if (pattern.startsWith('+.')) return suffixes.has(pattern.slice(2));
    if (pattern.startsWith('.')) return properSuffixes.has(pattern.slice(1));
    if (!pattern.includes('*')) return exact.has(pattern);

    const patternParts = pattern.split('.');
    const key = `${patternParts.length}:${patternParts.slice(patternParts.lastIndexOf('*') + 1).join('.')}`;
    return candidatesOf(key).some((parts) =>
      patternParts.every((part, index) => part === '*' || part === parts[index]),
    );
  };
}

function createHostFinder(hostEntries) {
  const exact = new Map();
  const plus = new Map();
  const dot = new Map();
  const wildcards = [];

  hostEntries.forEach((entry, index) => {
    const pattern = entry[0].toLowerCase();
    const level = hostSpecificity(pattern);
    if (level === 0) {
      wildcards.push(entry);
      return;
    }
    const [map, key] = level === 3 ? [exact, pattern] : level === 2 ? [plus, pattern.slice(2)] : [dot, pattern.slice(1)];
    if (!map.has(key)) map.set(key, { entry, index });
  });

  const firstOf = (map, keys) => {
    let found = null;
    for (const key of keys) {
      const item = map.get(key);
      if (item && (!found || item.index < found.index)) found = item;
    }
    return found?.entry;
  };

  return (domain) => {
    const exactEntry = exact.get(domain)?.entry;
    if (exactEntry) return exactEntry;

    const parts = domain.split('.');
    const suffixes = parts.map((_, i) => parts.slice(i).join('.'));
    return (
      firstOf(plus, suffixes) ??
      firstOf(dot, suffixes.slice(1)) ??
      wildcards.find(([pattern]) => matchDomainPattern(pattern, domain))
    );
  };
}

function applyHostsToProxies(proxies, hosts) {
  if (!hosts || typeof hosts !== 'object') return proxies;

  const hostEntries = Object.entries(hosts)
    .filter(
      ([, value]) => (typeof value === 'string' && value.length > 0) || (Array.isArray(value) && value.length > 0),
    )
    .sort((a, b) => hostSpecificity(b[0]) - hostSpecificity(a[0]));

  if (hostEntries.length === 0) return proxies;

  const targetOf = (value) => {
    if (Array.isArray(value)) value = value.find((v) => typeof v === 'string' && v.length > 0);
    return typeof value === 'string' && value.length > 0 ? value : null;
  };

  const findHost = createHostFinder(hostEntries);
  const resolveCache = new Map();
  const resolve = (server) => {
    const cached = resolveCache.get(server);
    if (cached !== undefined) return cached;

    const seen = new Set();
    let current = server.toLowerCase();
    let result = server;
    while (!seen.has(current)) {
      seen.add(current);
      const entry = findHost(current);
      const target = entry && targetOf(entry[1]);
      if (!target) break;
      result = target;
      current = target.toLowerCase();
    }
    resolveCache.set(server, result);
    return result;
  };

  return proxies.map((proxy) => {
    if (typeof proxy.server !== 'string') return proxy;
    const server = resolve(proxy.server);
    return server === proxy.server ? proxy : { ...proxy, server };
  });
}

function stripDnsSuffix(dns) {
  const str = String(dns);
  const hashIndex = str.indexOf('#');
  if (hashIndex === -1) return str;

  const prefix = str.slice(0, hashIndex).trim();

  const suffix = str
    .slice(hashIndex + 1)
    .toLowerCase()
    .trim();

  if (suffix.includes('direct') || suffix.includes('直连')) return `${prefix}#DIRECT`;

  return prefix;
}

function isIpAddress(server) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(server) || server.includes(':');
}

function simplifyDomainPolicy(policy) {
  const groups = Map.groupBy(
    Object.entries(policy).map(([domain, dns]) => ({
      domain,
      dns,
      dnsKey: JSON.stringify(Array.isArray(dns) ? dns.toSorted() : dns),
    })),
    ({ domain }) => {
      const parts = domain.split('.');
      return domain.startsWith('+.') || domain.startsWith('.') || domain.includes('*') || parts.length < 3
        ? `keep:${domain}`
        : parts.slice(-2).join('.');
    },
  );

  const result = {};

  for (const [suffix, domains] of groups) {
    const firstDnsKey = domains[0].dnsKey;
    const sameDns = domains.every(({ dnsKey }) => dnsKey === firstDnsKey);

    if (domains.length >= 2 && sameDns) {
      result[`+.${suffix}`] = domains[0].dns;
    } else {
      for (const { domain, dns } of domains) {
        result[domain] = dns;
      }
    }
  }

  return result;
}

function buildDnsAndHostsConfig(config, filteredProxies, dnsPolicyGroups) {
  const originalDnsConfig = config.dns || {};

  const proxyServerNameservers = originalDnsConfig['proxy-server-nameserver'] || [];
  const listenValue = originalDnsConfig.listen;

  const shouldRewriteByHosts =
    proxyServerNameservers.length === 1 &&
    typeof listenValue === 'string' &&
    listenValue.length > 0 &&
    (proxyServerNameservers.some((dns) => String(dns).toLowerCase().includes(listenValue.toLowerCase())) ||
      (listenValue.includes('0.0.0.0') &&
        proxyServerNameservers.some((dns) => String(dns).toLowerCase().includes('127.0.0.1'))));

  const mappedProxies = shouldRewriteByHosts ? applyHostsToProxies(filteredProxies, config.hosts) : filteredProxies;

  const proxyDomains = new Set(
    mappedProxies
      .filter((proxy) => typeof proxy.server === 'string')
      .map((proxy) => proxy.server.toLowerCase())
      .filter((server) => !isIpAddress(server)),
  );

  const matchProxyDomain = createDomainMatcher(proxyDomains);

  const privateProxyServerNameservers = shouldRewriteByHosts ? [] : proxyServerNameservers;

  const isCommonDns = (dns) => {
    const value = String(dns).trim().toLowerCase();
    if (value === 'system' || value === 'system://') return true;

    const host = dnsHost(value);
    return commonDnsIps.has(host) || commonDnsKeywords.some((keyword) => host.includes(keyword));
  };

  const privateDNS = [
    ...new Set(
      [...(originalDnsConfig.nameserver || []), ...privateProxyServerNameservers]
        .map(stripDnsSuffix)
        .filter((dns) => dns.length > 0 && !isCommonDns(dns)),
    ),
  ];

  const matchedProxyPolicy = {};
  for (const [domain, dns] of Object.entries({
    ...originalDnsConfig['nameserver-policy'],
    ...originalDnsConfig['proxy-server-nameserver-policy'],
  })) {
    if (!matchProxyDomain(domain)) continue;

    const stripedDns = Array.isArray(dns) ? dns.map(stripDnsSuffix).filter((d) => d.length > 0) : stripDnsSuffix(dns);
    if (Array.isArray(stripedDns) && stripedDns.length === 0) continue;

    matchedProxyPolicy[domain] = stripedDns;
  }

  if (privateDNS.length > 0 && Object.keys(matchedProxyPolicy).length === 0) {
    for (const domain of proxyDomains) {
      matchedProxyPolicy[domain] = privateDNS;
    }
  }

  const matchedPolicyDomains = Object.keys(matchedProxyPolicy);
  const proxyServerPolicy =
    proxyDomains.size === matchedPolicyDomains.length &&
      matchedPolicyDomains.every((domain) => proxyDomains.has(domain.toLowerCase()))
      ? simplifyDomainPolicy(matchedProxyPolicy)
      : matchedProxyPolicy;

  const originalFakeIpFilter = originalDnsConfig['fake-ip-filter'] || [];
  const proxyFakeIpFilter = originalFakeIpFilter.filter(matchProxyDomain);

  const nameserverPolicy = {
    'rule-set:private': 'system',
    'rule-set:douyin': douyinDNS,
  };
  for (const [provider, group] of dnsPolicyGroups) {
    nameserverPolicy[`rule-set:${provider}`] ??= policyDNS(group);
  }
  delete nameserverPolicy['rule-set:cn'];
  delete nameserverPolicy['rule-set:geolocation-!cn'];
  if (ruleOptionsEnable.优先国内DNS加速) {
    nameserverPolicy['rule-set:geolocation-!cn'] = foreignDNS;
  } else {
    nameserverPolicy['rule-set:cn'] = chinaDNS;
  }

  const dns = {
    enable: true,
    ipv6: true,
    'use-hosts': true,
    'default-nameserver': defaultDNS,
    'enhanced-mode': 'fake-ip',
    'fake-ip-filter': [
      '*',
      'rule-set:cn',
      'rule-set:private',
      'rule-set:fakeip_filter',
      ...proxyFakeIpFilter,
    ],
    'fake-ip-range': '198.18.0.1/15',
    'fake-ip-range6': '2001:2::1/48',
    nameserver: ruleOptionsEnable.优先国内DNS加速 ? chinaDNS : foreignDNS,
    'nameserver-policy': nameserverPolicy,
    'proxy-server-nameserver': proxyServerDNS,
    'direct-nameserver': chinaDNS,
    ...(Object.keys(proxyServerPolicy).length > 0 && {
      'proxy-server-nameserver-policy': proxyServerPolicy,
    }),
  };

  const proxyHosts = Object.fromEntries(
    Object.entries(config.hosts && typeof config.hosts === 'object' ? config.hosts : {}).filter(
      ([pattern, value]) =>
        ((typeof value === 'string' && value.length > 0) || (Array.isArray(value) && value.length > 0)) &&
        matchProxyDomain(pattern),
    ),
  );

  const hosts = {
    ...proxyHosts,

    'services.googleapis.cn': 'services.googleapis.com',

    'cloudflare-dns.com': ['1.1.1.1', '1.0.0.1'],
    'dns.google': ['8.8.8.8', '8.8.4.4'],
    'dns.alidns.com': ['223.5.5.5', '223.6.6.6', '2400:3200::1', '2400:3200:baba::1'],
    'doh.pub': ['120.53.53.53', '1.12.12.12', '2402:4e00:1::', '2402:4e00::'],
  };

  return { dns, hosts, proxies: mappedProxies };
}

function main(config) {
  const newConfig = {};

  // 强制开启严格进程识别，确保 Antigravity / Claude 进程规则与连接防漏审计生效
  newConfig['find-process-mode'] = 'strict';

  const filteredProxies = filterAndNormalizeProxies(config);

  const generatedRegionGroups = ruleOptionsEnable.极简国内外分流模式
    ? []
    : buildRegionGroups(filteredProxies);
  const { slotGroups, slotNamesBySlot } = buildSlotRegionGroups(generatedRegionGroups);
  const { landingProxies, landingGroups } = buildLandingChains(slotNamesBySlot, filteredProxies);

  const {
    orderedGroups,
    functionalRules,
    functionalIpRules,
    priorityRules,
    dnsPolicyGroups,
    finalRuleProviders,
  } = buildFunctionalGroups(filteredProxies, generatedRegionGroups);

  const { dns, hosts, proxies: mappedProxies } = buildDnsAndHostsConfig(config, filteredProxies, dnsPolicyGroups);

  newConfig.dns = dns;
  newConfig.hosts = hosts;

  newConfig.profile = {
    'store-selected': true,
    'store-fake-ip': true,
  };

  newConfig.ntp = {
    enable: true,
    'write-to-system': false,
    server: 'ntp.aliyun.com',
    port: 123,
    interval: 360,
  };

  newConfig.proxies = [...mappedProxies, ...directProxies, ...landingProxies];
  const orderedGroupsWithSlots = insertRegionSlotGroups(orderedGroups, generatedRegionGroups, slotGroups);
  const landingFreeNames = new Set([...generatedRegionGroups.map((group) => group.name), ...slotGroups.map((group) => group.name)]);
  newConfig['proxy-groups'] = [
    ...attachLandingNodes(orderedGroupsWithSlots, landingProxies, landingGroups, landingFreeNames),
    ...landingGroups,
  ];
  newConfig['rule-providers'] = finalRuleProviders;

  const protectedAiRules = fixedLandingTemplate
    ? [...serviceConfigs.find((svc) => svc.name === 'AI').rules,
      ...serviceConfigs.find((svc) => svc.name === 'AI').ipRules]
    : [];
  newConfig.rules = [
    ...(fixedLandingTemplate ? [
      ...(ruleOptionsEnable.禁用内核QUIC流量 ? blockQuicRules : []),
      ...aiGuardPriorityRules,
      ...protectedAiRules,
    ] : []),
    ...prefixRules,
    ...(!fixedLandingTemplate && ruleOptionsEnable.禁用内核QUIC流量 ? blockQuicRules : []),
    ...(!fixedLandingTemplate && aiProtectionEnabled() ? aiGuardPriorityRules : []),
    ...priorityRules,
    ...directRules,
    ...functionalRules,
    'RULE-SET,geolocation-!cn,默认代理',
    'RULE-SET,cn_ip,直连',
    'RULE-SET,private_ip,DIRECT',
    ...functionalIpRules,
    'MATCH,默认代理',
  ];

  return newConfig;
}
