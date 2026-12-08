namespace Fixtures
{
    public class Settings
    {
        public void Save(string pw)
        {
            Preferences.Set("password", pw); // expect-finding: cs.plaintext-storage covers: MAUI / Xamarin Preferences
        }

        public void SaveForms(string t)
        {
            Application.Current.Properties["authToken"] = t; // expect-finding: cs.plaintext-storage covers: Xamarin.Forms Application.Properties
        }

        // Hardened: secure storage / non-secret key.
        public async Task SaveSafe(string pw)
        {
            await SecureStorage.SetAsync("password", pw);
            Preferences.Set("theme", "dark");
        }
    }
}
