import type { CapacitorConfig } from '@capacitor/cli';

const config: CapacitorConfig = {
  appId: 'com.sentinalx.security',
  appName: 'SentinalX',
  webDir: 'dist/public',
  bundledWebRuntime: false,
  server: {
    androidScheme: 'https',
    iosScheme: 'https',
    // For hosted production on Hostinger, uncomment the url below to point
    // the native iOS/Android shell directly to your live Hostinger domain,
    // or keep bundled offline-first web assets and configure VITE_API_BASE_URL.
    // url: 'https://app.yourdomain.com',
    cleartext: false,
  },
  plugins: {
    SplashScreen: {
      launchShowDuration: 1500,
      backgroundColor: '#060B14',
      showSpinner: false,
    },
    StatusBar: {
      style: 'DARK',
      backgroundColor: '#060B14',
    },
  },
};

export default config;
