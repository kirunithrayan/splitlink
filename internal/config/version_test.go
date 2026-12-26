package config

import "testing"

func TestAnyVersion(t *testing.T) {
	const store = `C:\Program Files\WindowsApps\`
	for path, want := range map[string]string{
		// Microsoft Store apps, also one with a number in its own name.
		store + `5319275A.WhatsAppDesktop_2.2649.103.0_x64__cv1g1gvanyjgm\WhatsApp.Root.exe`:           store + `5319275A.WhatsAppDesktop_*_x64__cv1g1gvanyjgm\WhatsApp.Root.exe`,
		store + `SpotifyAB.SpotifyMusic_1.314.3042.0_x64__zpdnekdrzrea0\Spotify.exe`:                   store + `SpotifyAB.SpotifyMusic_*_x64__zpdnekdrzrea0\Spotify.exe`,
		store + `SAMSUNGELECTRONICSCO.LTD.SamsungSettings1.5_8.5.7.0_x64__3c1yjt4zspk6g\Host.exe`:      store + `SAMSUNGELECTRONICSCO.LTD.SamsungSettings1.5_*_x64__3c1yjt4zspk6g\Host.exe`,
		store + `Some.App_1.2.3.4_neutral_split.scale-100_abcdefghjkmnp\x64\App.exe`:                   store + `Some.App_*_neutral_split.scale-100_abcdefghjkmnp\x64\App.exe`,
		`C:\Users\me\AppData\Local\Discord\app-1.0.9274\Discord.exe`:                                   `C:\Users\me\AppData\Local\Discord\app-*\Discord.exe`,
		`C:\Users\me\AppData\Local\Chat\app-3.4.5-beta1\Chat.exe`:                                      `C:\Users\me\AppData\Local\Chat\app-*\Chat.exe`,
		`C:\Program Files (x86)\Microsoft\EdgeWebView\Application\159.0.4402.78\msedgewebview2.exe`:    `C:\Program Files (x86)\Microsoft\EdgeWebView\Application\*\msedgewebview2.exe`,
		`C:\Program Files\Microsoft OneDrive\26.218.1108.0006\OneDrive.Sync.Service.exe`:               `C:\Program Files\Microsoft OneDrive\*\OneDrive.Sync.Service.exe`,
		`C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.10-0\DefenderSessionHelper.exe`: `C:\ProgramData\Microsoft\Windows Defender\Platform\*\DefenderSessionHelper.exe`,
		`C:\Users\me\AppData\Local\JetBrains\Toolbox\apps\IDEA-U\ch-0\233.13135.103\bin\idea64.exe`:    `C:\Users\me\AppData\Local\JetBrains\Toolbox\apps\IDEA-U\ch-0\*\bin\idea64.exe`,
		`C:\Users\me\AppData\Local\Tool\2.1.358\30b9c0b19dc4\tool.exe`:                                 `C:\Users\me\AppData\Local\Tool\*\*\tool.exe`,
		`C:\Program Files\Blender Foundation\Blender 4.2\blender.exe`:                                  `C:\Program Files\Blender Foundation\Blender *\blender.exe`,
		`C:\Program Files\Java\jre1.8.0_391\bin\javaw.exe`:                                             `C:\Program Files\Java\jre*\bin\javaw.exe`,
		`D:\node-v20.1.0-win-x64\node.exe`:                                                             `D:\node-*\node.exe`,
		`D:\Tools\7-Zip 23.01\7zFM.exe`:                                                                `D:\Tools\7-Zip *\7zFM.exe`,

		`C:\Tools [old]\app-1.2.3\app.exe`: `C:\Tools [old]\app-*\app.exe`,

		// Nothing in these changes with an update.
		`C:\Program Files\Mozilla Firefox\firefox.exe`:                        "",
		`C:\Users\me\AppData\Local\Epic Games\Launcher\EpicGamesLauncher.exe`: "",
		`C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`:         "",
		`C:\Program Files\Adobe\Adobe Photoshop 2026\Photoshop.exe`:           "",
		`C:\Program Files\Tool\30b9c0b19dc4\tool.exe`:                         "", // no version above it
		`C:\Tools\My App 1.2.exe`:                                             "",
		`C:\Users\anna.1.2\Chat\Chat.exe`:                                     "", // a person
		`C:\Program Files\2.1\Launcher.exe`:                                   "", // any program could match
		`D:\3.11\python.exe`:                                                  "",
		`C:\Games\a1.2\Launcher.exe`:                                          "", // too little is left
		`C:\Tools\1.2.3-App\app.exe`:                                          "",
		"discord.exe":                                                         "",
		`C:\Users\*\AppData\Local\Discord\app-*\Discord.exe`:                  "",
		`C:\Users\me\AppData\Local\Discord\app-1.0.9*\Discord.exe`:            "", // as the user wrote it
	} {
		if want == "" {
			want = path
		}
		got := AnyVersion(path)
		if got != want {
			t.Errorf("%s\n got %s\nwant %s", path, got, want)
		}
		if err := CheckApp(got); err != nil {
			t.Errorf("%s cannot be used in a rule: %v", got, err)
		}
		if !Matches(got, path) {
			t.Errorf("%s does not match %s", got, path)
		}
		if AnyVersion(got) != got {
			t.Errorf("%s changes again, to %s", got, AnyVersion(got))
		}
	}
}

// The point of it: the next version matches, and nothing else does.
func TestAnyVersionCoversTheNextOne(t *testing.T) {
	match := AnyVersion(`C:\Program Files\WindowsApps\SpotifyAB.SpotifyMusic_1.314.3042.0_x64__zpdnekdrzrea0\Spotify.exe`)
	for path, want := range map[string]bool{
		`C:\Program Files\WindowsApps\SpotifyAB.SpotifyMusic_1.314.3042.0_x64__zpdnekdrzrea0\Spotify.exe`:       true,
		`C:\Program Files\WindowsApps\SpotifyAB.SpotifyMusic_1.315.10.0_x64__zpdnekdrzrea0\Spotify.exe`:         true,
		`C:\PROGRAM FILES\windowsapps\spotifyab.spotifymusic_2.0.0.0_x64__zpdnekdrzrea0\spotify.exe`:            true,
		`C:\Program Files\WindowsApps\SpotifyAB.SpotifyMusic_1.315.10.0_x64__zpdnekdrzrea0\SpotifyLauncher.exe`: false,
		`C:\Program Files\WindowsApps\Other.SpotifyMusic_1.315.10.0_x64__zpdnekdrzrea0\Spotify.exe`:             false,
		`C:\Program Files\WindowsApps\SpotifyAB.SpotifyMusic_1.315.10.0_x64__aaaaaaaaaaaaa\Spotify.exe`:         false, // another publisher
		`C:\Program Files\WindowsApps\SpotifyAB.SpotifyMusic_1.0.0.0_x64__zpdnekdrzrea0\sub\Spotify.exe`:        false,
	} {
		if got := Matches(match, path); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
}
