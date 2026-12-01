export type PermissionState = "GRANTED" | "NOT_GRANTED" | "NOT_REQUIRED";

export type NativeRuntimeSnapshot = {
  schemaVersion: 1;
  bridgeVersion: string;
  device: {
    manufacturer: string;
    model: string;
    androidRelease: string;
    androidApiLevel: number;
    supportedAbis: string[];
  };
  root: {
    status: "POSSIBLE" | "NOT_DETECTED";
    evidence: string[];
    method: "READ_ONLY_FILESYSTEM_INDICATORS";
    caveat: string;
  };
  hardware: {
    bluetoothLe: boolean;
    nfc: boolean;
    usbHost: boolean;
  };
  permissions: {
    bluetoothScan: PermissionState;
    bluetoothConnect: PermissionState;
    legacyFineLocation: PermissionState;
  };
};

export type EnigmaRuntimeNativeModule = {
  getRuntimeSnapshot(): Promise<NativeRuntimeSnapshot>;
  scanBlePassive(durationSeconds: number): Promise<Array<{ deviceId: string; rssi: number; serviceUuids: string[] }>>;
  scanNfcReadOnly(durationSeconds: number): Promise<null | { tagId: string; technologies: string[]; ndef: null | { maxSizeBytes: number; writable: boolean; records: Array<{ tnf: number; type: string; payloadBytes: number }> } }>;
  writeNfcText(text: string, confirmation: string, durationSeconds: number): Promise<{ status: "WRITTEN"; recordType: "NDEF_TEXT"; characters: number; messageBytes: number }>;
  listUsbHostDevices(): Promise<Array<{ deviceId: number; vendorId: number; productId: number; deviceClass: number; deviceSubclass: number; protocol: number; interfaceCount: number; interfaces: Array<{ interfaceClass: number; interfaceSubclass: number; protocol: number }> }>>;
  inspectUsbHostDevice(deviceId: number): Promise<{ deviceId: number; vendorId: number; productId: number; deviceDescriptorBytes: number; configurationDescriptorBytes: number; rawDescriptorBytes: number; descriptorSha256: string; readOnly: true; operations: string[]; limitations: string }>;
  listBondedBluetoothDevices(): Promise<Array<{ deviceId: string; type: number; bondState: number }>>;
};
