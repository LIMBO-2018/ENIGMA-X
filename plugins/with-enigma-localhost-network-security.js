const fs = require("node:fs");
const path = require("node:path");
const { withAndroidManifest, withDangerousMod } = require("@expo/config-plugins");

const NETWORK_SECURITY_CONFIG = `<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <base-config cleartextTrafficPermitted="false" />
  <domain-config cleartextTrafficPermitted="true">
    <domain includeSubdomains="false">127.0.0.1</domain>
    <domain includeSubdomains="false">localhost</domain>
  </domain-config>
</network-security-config>
`;

function withEnigmaLocalhostNetworkSecurity(config) {
  config = withAndroidManifest(config, (mod) => {
    const application = mod.modResults.manifest.application?.[0];
    if (!application) throw new Error("ENIGMA X could not locate the Android application manifest entry.");
    application.$ = application.$ || {};
    application.$["android:networkSecurityConfig"] = "@xml/enigma_network_security_config";
    application.$["android:usesCleartextTraffic"] = "false";
    return mod;
  });

  config = withDangerousMod(config, ["android", async (mod) => {
    const xmlDirectory = path.join(mod.modRequest.platformProjectRoot, "app", "src", "main", "res", "xml");
    fs.mkdirSync(xmlDirectory, { recursive: true });
    fs.writeFileSync(path.join(xmlDirectory, "enigma_network_security_config.xml"), NETWORK_SECURITY_CONFIG, "utf8");
    return mod;
  }]);

  return config;
}

module.exports = withEnigmaLocalhostNetworkSecurity;
