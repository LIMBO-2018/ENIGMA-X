import { Platform } from "react-native";
import NativeRuntimeModule from "../../modules/enigma-runtime/src/EnigmaRuntimeModule";
import type { NativeRuntimeSnapshot } from "../../modules/enigma-runtime/src/EnigmaRuntime.types";

export type RuntimeReadResult = {
  bridgeStatus: "AVAILABLE" | "MISSING" | "ERROR";
  platform: string;
  androidApiLevel: number | null;
  snapshot: NativeRuntimeSnapshot | null;
  message: string;
};

function isSnapshot(value: unknown): value is NativeRuntimeSnapshot {
  if (!value || typeof value !== "object") return false;
  const snapshot = value as Partial<NativeRuntimeSnapshot>;
  return snapshot.schemaVersion === 1
    && typeof snapshot.bridgeVersion === "string"
    && typeof snapshot.device?.androidApiLevel === "number"
    && (snapshot.root?.status === "POSSIBLE" || snapshot.root?.status === "NOT_DETECTED")
    && typeof snapshot.hardware?.bluetoothLe === "boolean"
    && typeof snapshot.hardware?.nfc === "boolean"
    && typeof snapshot.hardware?.usbHost === "boolean";
}

export async function readNativeRuntime(): Promise<RuntimeReadResult> {
  const platform = Platform.OS.toUpperCase();
  const androidApiLevel = Platform.OS === "android" && typeof Platform.Version === "number"
    ? Platform.Version
    : null;

  if (Platform.OS !== "android") {
    return {
      bridgeStatus: "MISSING",
      platform,
      androidApiLevel,
      snapshot: null,
      message: "The ENIGMA native runtime bridge currently supports Android only.",
    };
  }

  if (!NativeRuntimeModule) {
    return {
      bridgeStatus: "MISSING",
      platform,
      androidApiLevel,
      snapshot: null,
      message: "Native bridge is not installed in this build. Rebuild the Android development client after prebuild.",
    };
  }

  try {
    const result: unknown = await NativeRuntimeModule.getRuntimeSnapshot();
    if (!isSnapshot(result)) {
      return {
        bridgeStatus: "ERROR",
        platform,
        androidApiLevel,
        snapshot: null,
        message: "Native bridge returned an unsupported or incomplete schema.",
      };
    }
    return {
      bridgeStatus: "AVAILABLE",
      platform,
      androidApiLevel: result.device.androidApiLevel,
      snapshot: result,
      message: "Read-only native device inspection completed.",
    };
  } catch (error) {
    return {
      bridgeStatus: "ERROR",
      platform,
      androidApiLevel,
      snapshot: null,
      message: error instanceof Error ? error.message : "Native runtime inspection failed.",
    };
  }
}
