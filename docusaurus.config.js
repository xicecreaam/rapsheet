import {themes as prismThemes} from 'prism-react-renderer';

/** @type {import('@docusaurus/types').Config} */
const config = {
  title: 'RapSheet',
  tagline: 'Run verification for NFS Most Wanted (2005) speedruns',
  favicon: 'img/rapsheet-logo.png',

  future: {
    v4: true,
      faster: {
      swcHtmlMinimizer: false,
    },
  },

  url: 'https://xicecreaam.github.io',
  baseUrl: '/rapsheet/',
  organizationName: 'xicecreaam',
  projectName: 'rapsheet',

  onBrokenLinks: 'warn',

  i18n: {
    defaultLocale: 'en',
    locales: ['en'],
  },

  presets: [
    [
      'classic',
      /** @type {import('@docusaurus/preset-classic').Options} */
      ({
        docs: false,
        blog: false,
        theme: {
          customCss: './src/css/custom.css',
        },
      }),
    ],
  ],

  themeConfig:
    /** @type {import('@docusaurus/preset-classic').ThemeConfig} */
    ({
      image: 'img/rapsheet-logo.png',
      colorMode: {
        defaultMode: 'dark',
        disableSwitch: true,
        respectPrefersColorScheme: false,
      },
      navbar: {
        title: 'Run verification for NFS Most Wanted (2005) runs',
        items: [
          {
            href: 'https://xicecreaam.github.io/nfsd-recreation/',
            label: 'Need for SpeedDocs',
            position: 'right',
          },
        ],
      },
      footer: {
        style: 'dark',
        links: [
          {
            title: 'Community',
            items: [
              {
                label: 'Speedrun.com NFS:MW (2005) page',
                href: 'https://www.speedrun.com/nfsmw05',
              },
              {
                label: 'Need for SpeedRuns "NFSR" Discord',
                href: 'https://discord.gg/0q21vTfIVQ7xibxy',
              },
            ],
          },
        ],
        copyright: `Copyright © ${new Date().getFullYear()} RapSheet by <a href="https://www.twitch.tv/xicecreaam" style="color: inherit;">icec̄ream</a>.`,
      },
      prism: {
        theme: prismThemes.github,
        darkTheme: prismThemes.dracula,
      },
    }),
};

export default config;