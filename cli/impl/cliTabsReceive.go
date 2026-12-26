package impl

import (
	"ffsyncclient/cli"
	"ffsyncclient/consts"
	"ffsyncclient/fferr"
	"ffsyncclient/goext/langext"
	"ffsyncclient/syncclient"
	"fmt"
)

type CLIArgumentsTabsReceive struct {
	All bool

	CLIArgumentsDevicesUtil
}

func NewCLIArgumentsTabsReceive() *CLIArgumentsTabsReceive {
	return &CLIArgumentsTabsReceive{}
}

func (a *CLIArgumentsTabsReceive) Mode() cli.Mode {
	return cli.ModeTabsReceive
}

func (a *CLIArgumentsTabsReceive) PositionArgCount() (*int, *int) {
	return langext.Ptr(0), langext.Ptr(0)
}

func (a *CLIArgumentsTabsReceive) AvailableOutputFormats() []cli.OutputFormat {
	return []cli.OutputFormat{cli.OutputFormatText, cli.OutputFormatTable, cli.OutputFormatJson}
}

func (a *CLIArgumentsTabsReceive) ShortHelp() [][]string {
	return [][]string{
		{"ffsclient tabs receive", "List the tabs sent to this client since the last call"},
		{"          [--all]", "List all tabs still stored on the server"},
	}
}

func (a *CLIArgumentsTabsReceive) FullHelp() []string {
	return []string{
		"$> ffsclient tabs receive [--all]",
		"",
		"List the tabs that other devices sent to this client since the last call.",
		"",
		"The first call makes this client show up as a send-tab target on your other devices.",
	}
}

func (a *CLIArgumentsTabsReceive) Init(positionalArgs []string, optionArgs []cli.ArgumentTuple) error {
	for _, arg := range optionArgs {
		if arg.Key == "all" && arg.Value == nil {
			a.All = true
			continue
		}
		return fferr.DirectOutput.New("Unknown argument: " + arg.Key)
	}
	return nil
}

func (a *CLIArgumentsTabsReceive) Execute(ctx *cli.FFSContext) error {
	format := langext.Coalesce(ctx.Opt.Format, cli.OutputFormatText)
	if format != cli.OutputFormatText && format != cli.OutputFormatTable && format != cli.OutputFormatJson {
		return fferr.NewDirectOutput(consts.ExitcodeUnsupportedOutputFormat, "Unsupported output-format: "+format.String())
	}

	client, session, err := a.initDeviceClient(ctx)
	if err != nil {
		return err
	}
	cfp, err := ctx.AbsSessionFilePath()
	if err != nil {
		return err
	}
	statePath := cfp + ".device"

	state, err := syncclient.LoadDeviceState(statePath)
	if err != nil {
		return err
	}
	devices, err := client.ListDevices(ctx, session)
	if err != nil {
		return err
	}
	registered, err := client.EnsureReceiver(ctx, session, devices, &state, statePath)
	if err != nil {
		return err
	}
	if registered {
		ctx.PrintErrorMessage("This client can now receive tabs.")
	}

	index := state.LastIndex + 1
	if a.All {
		index = 0
	}
	tabs, lastIndex, failed, err := client.ReceiveTabs(ctx, session, state, index)
	if err != nil {
		return err
	}
	if failed > 0 {
		ctx.PrintErrorMessage(fmt.Sprintf("%d tab(s) could not be decrypted", failed))
	}

	names := make(map[string]string, len(devices))
	for _, d := range devices {
		names[d.ID] = d.Name
	}

	switch format {
	case cli.OutputFormatJson:
		result := make([]map[string]any, 0, len(tabs))
		for _, t := range tabs {
			result = append(result, map[string]any{"url": t.URL, "title": t.Title, "private": t.Private, "sender": names[t.SenderID]})
		}
		ctx.PrintPrimaryOutputJSON(result)
	case cli.OutputFormatTable:
		table := [][]string{{"SENDER", "TITLE", "URL"}}
		for _, t := range tabs {
			table = append(table, []string{names[t.SenderID], t.Title, t.URL})
		}
		ctx.PrintPrimaryOutputTable(table)
	default:
		for _, t := range tabs {
			ctx.PrintPrimaryOutput(t.URL)
		}
	}

	state.LastIndex = lastIndex
	return state.Save(statePath)
}
