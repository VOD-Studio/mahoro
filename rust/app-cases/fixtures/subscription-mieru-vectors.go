// Read a JSON array of Mieru subscription strings and record the pinned converter output.
package main

import (
	"encoding/json"
	"log"
	"os"

	"github.com/metacubex/mihomo/common/convert"
)

func main() {
	var inputs []string
	if err := json.NewDecoder(os.Stdin).Decode(&inputs); err != nil {
		log.Fatal(err)
	}
	output := json.NewEncoder(os.Stdout)
	output.SetEscapeHTML(false)
	for _, input := range inputs {
		proxies, err := convert.ConvertsV2Ray([]byte(input))
		entry := map[string]any{"input": input}
		if err == nil {
			entry["proxies"] = proxies
		} else {
			entry["error"] = err.Error()
		}
		if err := output.Encode(entry); err != nil {
			log.Fatal(err)
		}
	}
}
