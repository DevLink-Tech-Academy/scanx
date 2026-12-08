import android.content.SharedPreferences

class PlaintextStorage {
    fun save(editor: SharedPreferences.Editor, pwd: String) {
        editor.putString("password", pwd) // expect-finding: kt.plaintext-storage covers: Android SharedPreferences
    }

    // Hardened: non-sensitive preference.
    fun theme(editor: SharedPreferences.Editor, theme: String) {
        editor.putString("theme", theme)
    }
}

// Depth phase 4: Jetpack DataStore Preferences.
class DataStoreStorage {
    suspend fun save(dataStore: DataStore<Preferences>, pwd: String) {
        dataStore.edit { preferences ->
            preferences[stringPreferencesKey("password")] = pwd // expect-finding: kt.plaintext-storage covers: Jetpack DataStore
        }
    }

    // Hardened: non-sensitive preference.
    suspend fun theme(dataStore: DataStore<Preferences>, theme: String) {
        dataStore.edit { preferences ->
            preferences[stringPreferencesKey("theme")] = theme
        }
    }
}
