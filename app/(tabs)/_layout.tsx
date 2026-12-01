import MaterialIcons from "@expo/vector-icons/MaterialIcons";
import { Tabs } from "expo-router";
import { Platform } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { COLORS } from "@/lib/enigma/model";
import { useColors } from "@/hooks/use-colors";

const tabs = [
  { name: "index", title: "Dashboard", icon: "space-dashboard" as const },
  { name: "arsenal", title: "Arsenal", icon: "grid-view" as const },
  { name: "intelligence", title: "Intel", icon: "travel-explore" as const },
  { name: "reports", title: "Reports", icon: "description" as const },
  { name: "settings", title: "Settings", icon: "tune" as const },
];

export default function TabLayout() {
  const colors = useColors();
  const insets = useSafeAreaInsets();
  const bottomPadding = Platform.OS === "web" ? 10 : Math.max(insets.bottom, 8);
  return (
    <Tabs screenOptions={{ headerShown: false, tabBarActiveTintColor: COLORS.emerald, tabBarInactiveTintColor: colors.muted, tabBarStyle: { height: 62 + bottomPadding, paddingTop: 7, paddingBottom: bottomPadding, backgroundColor: COLORS.ink, borderTopColor: COLORS.line, borderTopWidth: 1 }, tabBarLabelStyle: { fontSize: 10, fontWeight: "700", letterSpacing: 0.2 } }}>
      {tabs.map((tab) => (
        <Tabs.Screen key={tab.name} name={tab.name} options={{ title: tab.title, tabBarIcon: ({ color, size }) => <MaterialIcons name={tab.icon} size={size ?? 22} color={color as string} /> }} />
      ))}
    </Tabs>
  );
}
