import { requireNativeModule } from "expo-modules-core";
import type { EnigmaRuntimeNativeModule } from "./EnigmaRuntime.types";

let runtimeModule: EnigmaRuntimeNativeModule | null = null;
try {
  runtimeModule = requireNativeModule<EnigmaRuntimeNativeModule>("EnigmaRuntime");
} catch {
  // Expo Go, web and older development builds do not contain this local module.
}

export default runtimeModule;
