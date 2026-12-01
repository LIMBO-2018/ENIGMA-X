import { PermissionsAndroid, Platform } from "react-native";
import NativeRuntimeModule from "../../modules/enigma-runtime/src/EnigmaRuntimeModule";

export type BleObservation = { deviceId: string; rssi: number; serviceUuids: string[] };

export async function scanNearbyBle(durationSeconds = 8): Promise<BleObservation[]> {
  if (Platform.OS !== "android") throw new Error("Passive BLE observation is currently supported on Android only.");
  if (!NativeRuntimeModule) throw new Error("The ENIGMA native module is missing. Rebuild the Android development client after prebuild.");

  const permissions = Platform.Version >= 31
    ? [PermissionsAndroid.PERMISSIONS.BLUETOOTH_SCAN, PermissionsAndroid.PERMISSIONS.BLUETOOTH_CONNECT]
    : [PermissionsAndroid.PERMISSIONS.ACCESS_FINE_LOCATION];
  const granted = await PermissionsAndroid.requestMultiple(permissions);
  const denied = permissions.filter((permission) => granted[permission] !== PermissionsAndroid.RESULTS.GRANTED);
  if (denied.length > 0) throw new Error("Bluetooth observation permission was not granted.");

  const safeDuration = Math.max(5, Math.min(15, Math.trunc(durationSeconds)));
  return NativeRuntimeModule.scanBlePassive(safeDuration);
}

export type UsbHostObservation = {
  deviceId: number;
  vendorId: number;
  productId: number;
  deviceClass: number;
  deviceSubclass: number;
  protocol: number;
  interfaceCount: number;
  interfaces: Array<{ interfaceClass: number; interfaceSubclass: number; protocol: number }>;
};

export type BluetoothBondObservation = { deviceId: string; type: number; bondState: number };
export type NfcTagObservation = null | {
  tagId: string;
  technologies: string[];
  ndef: null | { maxSizeBytes: number; writable: boolean; records: Array<{ tnf: number; type: string; payloadBytes: number }> };
};

export async function inspectUsbHostDevices(): Promise<UsbHostObservation[]> {
  if (Platform.OS !== "android") throw new Error("USB Host inventory is currently supported on Android only.");
  if (!NativeRuntimeModule) throw new Error("The ENIGMA native module is missing. Rebuild the Android development client after prebuild.");
  return NativeRuntimeModule.listUsbHostDevices();
}

export async function inspectBondedBluetoothDevices(): Promise<BluetoothBondObservation[]> {
  if (Platform.OS !== "android") throw new Error("Paired Bluetooth inventory is currently supported on Android only.");
  if (!NativeRuntimeModule) throw new Error("The ENIGMA native module is missing. Rebuild the Android development client after prebuild.");
  if (Platform.Version >= 31) {
    const permission = PermissionsAndroid.PERMISSIONS.BLUETOOTH_CONNECT;
    const granted = await PermissionsAndroid.request(permission);
    if (granted !== PermissionsAndroid.RESULTS.GRANTED) throw new Error("Bluetooth Connect permission was not granted.");
  }
  return NativeRuntimeModule.listBondedBluetoothDevices();
}

export async function scanNfcTagReadOnly(durationSeconds = 8): Promise<NfcTagObservation> {
  if (Platform.OS !== "android") throw new Error("NFC tag observation is currently supported on Android only.");
  if (!NativeRuntimeModule) throw new Error("The ENIGMA native module is missing. Rebuild the Android development client after prebuild.");
  const safeDuration = Math.max(5, Math.min(15, Math.trunc(durationSeconds)));
  return NativeRuntimeModule.scanNfcReadOnly(safeDuration);
}


export type UsbDescriptorInspection = {
  deviceId: number; vendorId: number; productId: number; deviceDescriptorBytes: number;
  configurationDescriptorBytes: number; rawDescriptorBytes: number; descriptorSha256: string;
  readOnly: true; operations: string[]; limitations: string;
};

export async function inspectUsbHostDevice(deviceId: number): Promise<UsbDescriptorInspection> {
  if (Platform.OS !== "android") throw new Error("Read-only USB descriptor inspection is currently supported on Android only.");
  if (!NativeRuntimeModule) throw new Error("The ENIGMA native module is missing. Rebuild the Android development client after prebuild.");
  if (!Number.isInteger(deviceId) || deviceId < 0) throw new Error("Select one currently attached USB device.");
  return NativeRuntimeModule.inspectUsbHostDevice(deviceId);
}

export async function writeNfcPlainText(text: string): Promise<{ status: "WRITTEN"; recordType: "NDEF_TEXT"; characters: number; messageBytes: number }> {
  if (Platform.OS !== "android") throw new Error("NFC NDEF text writing is currently supported on Android only.");
  if (!NativeRuntimeModule) throw new Error("The ENIGMA native module is missing. Rebuild the Android development client after prebuild.");
  if (typeof text !== "string" || !text.trim() || text.length > 500) throw new Error("Enter 1–500 characters of plain text.");
  return NativeRuntimeModule.writeNfcText(text, "WRITE TEXT TO MY OWN NFC TAG", 10);
}
