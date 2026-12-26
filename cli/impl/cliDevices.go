package impl

import (
	"ffsyncclient/cli"
	"ffsyncclient/consts"
	"ffsyncclient/fferr"
	"ffsyncclient/goext/langext"
	"ffsyncclient/syncclient"
	"strings"
	"time"
)

type CLIArgumentsDevicesUtil struct {
	CLIArgumentsBaseUtil
}

func (a *CLIArgumentsDevicesUtil) initDeviceClient(ctx *cli.FFSContext) (*syncclient.FxAClient, syncclient.FFSyncSession, error) {
	if ctx.Opt.ManualAuthLoginEmail != nil || ctx.Opt.ManualAuthLoginPassword != nil {
		return a.InitClient(ctx)
	}

	cfp, err := ctx.AbsSessionFilePath()
	if err != nil {
		return nil, syncclient.FFSyncSession{}, err
	}
	if !langext.FileExists(cfp) {
		return nil, syncclient.FFSyncSession{}, fferr.NewDirectOutput(consts.ExitcodeNoLogin, "Sessionfile does not exist.\nUse `ffsclient login <email> <password>` first")
	}

	// Device commands only need the sessionToken, so the sync session is not refreshed here.
	session, err := syncclient.LoadSession(ctx, cfp)
	if err != nil {
		return nil, syncclient.FFSyncSession{}, err
	}

	return syncclient.NewFxAClient(ctx, ctx.Opt.AuthServerURL), session, nil
}

// findDevice prefers an exact id over an exact name over part of a name.
func findDevice(devices []syncclient.Device, query string, command string) (syncclient.Device, error) {
	matchers := []func(d syncclient.Device) bool{
		func(d syncclient.Device) bool { return d.ID == query },
		func(d syncclient.Device) bool { return strings.EqualFold(d.Name, query) },
		func(d syncclient.Device) bool {
			return strings.Contains(strings.ToLower(d.Name), strings.ToLower(query))
		},
	}

	for _, match := range matchers {
		var found []syncclient.Device
		for _, d := range devices {
			if !d.IsCurrentDevice && d.Supports(command) && match(d) {
				found = append(found, d)
			}
		}
		if len(found) > 1 {
			return syncclient.Device{}, fferr.DirectOutput.New("More than one device matches '" + query + "', use the id from `ffsclient devices`")
		}
		if len(found) == 1 && query != "" {
			return found[0], nil
		}
	}
	return syncclient.Device{}, fferr.DirectOutput.New("No device that supports this matches '" + query + "', see `ffsclient devices`")
}

type CLIArgumentsDevices struct {
	CLIArgumentsDevicesUtil
}

func NewCLIArgumentsDevices() *CLIArgumentsDevices {
	return &CLIArgumentsDevices{}
}

func (a *CLIArgumentsDevices) Mode() cli.Mode {
	return cli.ModeDevices
}

func (a *CLIArgumentsDevices) PositionArgCount() (*int, *int) {
	return langext.Ptr(0), langext.Ptr(0)
}

func (a *CLIArgumentsDevices) AvailableOutputFormats() []cli.OutputFormat {
	return []cli.OutputFormat{cli.OutputFormatTable, cli.OutputFormatText, cli.OutputFormatJson}
}

func (a *CLIArgumentsDevices) ShortHelp() [][]string {
	return [][]string{
		{"ffsclient devices", "List the devices of the account"},
	}
}

func (a *CLIArgumentsDevices) FullHelp() []string {
	return []string{
		"$> ffsclient devices",
		"",
		"List the devices of the account, and whether tabs can be sent to them.",
	}
}

func (a *CLIArgumentsDevices) Init(positionalArgs []string, optionArgs []cli.ArgumentTuple) error {
	for _, arg := range optionArgs {
		return fferr.DirectOutput.New("Unknown argument: " + arg.Key)
	}
	return nil
}

func (a *CLIArgumentsDevices) Execute(ctx *cli.FFSContext) error {
	client, session, err := a.initDeviceClient(ctx)
	if err != nil {
		return err
	}
	devices, err := client.ListDevices(ctx, session)
	if err != nil {
		return err
	}

	switch langext.Coalesce(ctx.Opt.Format, cli.OutputFormatTable) {
	case cli.OutputFormatTable, cli.OutputFormatText:
		table := [][]string{{"ID", "NAME", "TYPE", "SEND-TAB", "LAST-SEEN"}}
		for _, d := range devices {
			name := d.Name
			if d.IsCurrentDevice {
				name += " (this)"
			}
			send := "no"
			if d.Supports(syncclient.CommandOpenURI) {
				send = "yes"
			}
			seen := ""
			if d.LastAccessTime > 0 {
				seen = time.UnixMilli(d.LastAccessTime).In(ctx.Opt.TimeZone).Format(ctx.Opt.TimeFormat)
			}
			table = append(table, []string{d.ID, name, d.Type, send, seen})
		}
		ctx.PrintPrimaryOutputTable(table)
		return nil

	case cli.OutputFormatJson:
		result := make([]map[string]any, 0, len(devices))
		for _, d := range devices {
			result = append(result, map[string]any{
				"id":             d.ID,
				"name":           d.Name,
				"type":           d.Type,
				"current":        d.IsCurrentDevice,
				"sendTab":        d.Supports(syncclient.CommandOpenURI),
				"closeTab":       d.Supports(syncclient.CommandCloseURI),
				"lastAccessTime": d.LastAccessTime,
			})
		}
		ctx.PrintPrimaryOutputJSON(result)
		return nil

	default:
		return fferr.NewDirectOutput(consts.ExitcodeUnsupportedOutputFormat, "Unsupported output-format: "+ctx.Opt.Format.String())
	}
}
