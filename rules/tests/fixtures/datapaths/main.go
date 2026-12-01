// Names the files and keys the string rules look for: browser credential and
// cookie stores, wallet and messenger data, the Run key, schtasks and the
// machine id. It only prints whether each path exists. Built for the rule
// tests, plain and with garble, never run.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

func check(parts ...string) {
	path := filepath.Join(parts...)
	_, err := os.Stat(path)
	fmt.Println(path, err == nil)
}

func main() {
	local := os.Getenv("LOCALAPPDATA")
	roaming := os.Getenv("APPDATA")

	profile := filepath.Join(local, "Google", "Chrome", "User Data")
	check(profile, "Local State")
	check(profile, "Default", "Login Data")
	check(profile, "Default", "Network", "Cookies")
	check(roaming, "Mozilla", "Firefox", "Profiles", "default", "cookies.sqlite")

	check(roaming, "Exodus", "exodus.wallet")
	check(roaming, "Electrum", "wallets")
	check(roaming, "Bitcoin", "wallet.dat")
	check(profile, "Default", "Local Extension Settings", "nkbihfbeogaeaoehlefnkodbefgpgknn")

	check(roaming, "discord", "Local Storage", "leveldb")
	check(roaming, "Telegram Desktop", "tdata")

	fmt.Println(`Software\Microsoft\Windows\CurrentVersion\Run`)
	fmt.Println(`SOFTWARE\Microsoft\Cryptography`, "MachineGuid")
	check("/etc/machine-id")
	fmt.Println(exec.Command("schtasks.exe", "/Query").Run())
}
