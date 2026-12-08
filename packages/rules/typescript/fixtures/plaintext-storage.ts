function remember(pwd: string, token: string) {
  localStorage.setItem("password", pwd); // expect-finding: js.plaintext-storage covers: localStorage
  sessionStorage.setItem("authToken", token); // expect-finding: js.plaintext-storage covers: sessionStorage
}
// Hardened: non-sensitive preference.
function prefs(theme: string) {
  localStorage.setItem("theme", theme);
}

// Depth parity (phase 4): React Native AsyncStorage.
declare const AsyncStorage: any, Keychain: any;
async function rememberNative(pwd: string, token: string) {
  await AsyncStorage.setItem("password", pwd); // expect-finding: js.plaintext-storage  covers: React Native AsyncStorage
  await AsyncStorage.setItem('accessToken', token); // expect-finding: js.plaintext-storage  covers: React Native AsyncStorage
}
// Hardened: non-sensitive AsyncStorage key; the credential goes to the keychain.
async function prefsNative(theme: string, user: string, pwd: string) {
  await AsyncStorage.setItem("theme", theme);
  await Keychain.setGenericPassword(user, pwd);
}
