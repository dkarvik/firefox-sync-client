package impl

import (
	"ffsyncclient/cli"
	"ffsyncclient/consts"
	"ffsyncclient/fferr"
	"ffsyncclient/goext/langext"
	"ffsyncclient/syncclient"
	"fmt"
	"net/url"

	"github.com/joomcode/errorx"
)

type CLIArgumentsTabsSend struct {
	URL    string
	Target string
	Title  string

	CLIArgumentsDevicesUtil
}

func NewCLIArgumentsTabsSend() *CLIArgumentsTabsSend {
	return &CLIArgumentsTabsSend{}
}

func (a *CLIArgumentsTabsSend) Mode() cli.Mode {
	return cli.ModeTabsSend
}

func (a *CLIArgumentsTabsSend) PositionArgCount() (*int, *int) {
	return langext.Ptr(2), langext.Ptr(2)
}

func (a *CLIArgumentsTabsSend) AvailableOutputFormats() []cli.OutputFormat {
	return []cli.OutputFormat{cli.OutputFormatText}
}

func (a *CLIArgumentsTabsSend) ShortHelp() [][]string {
	return [][]string{
		{"ffsclient tabs send <url> <device>", "Send a tab to a device"},
		{"          [--title <t>]", "Title shown on the receiving device (defaults to the url)"},
	}
}

func (a *CLIArgumentsTabsSend) FullHelp() []string {
	return []string{
		"$> ffsclient tabs send <url> <device> [--title <t>]",
		"",
		"Send a tab to a device.",
		"",
		"A device is an id, a name, or a unique part of a name (case-insensitive), see `ffsclient devices`",
	}
}

func (a *CLIArgumentsTabsSend) Init(positionalArgs []string, optionArgs []cli.ArgumentTuple) error {
	a.URL = positionalArgs[0]
	a.Target = positionalArgs[1]
	a.Title = a.URL

	if err := validateTabURL(a.URL); err != nil {
		return err
	}

	for _, arg := range optionArgs {
		if arg.Key == "title" && arg.Value != nil {
			a.Title = *arg.Value
			continue
		}
		return fferr.DirectOutput.New("Unknown argument: " + arg.Key)
	}
	return nil
}

func validateTabURL(v string) error {
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fferr.DirectOutput.New("Not a http(s) url: " + v)
	}
	return nil
}

func (a *CLIArgumentsTabsSend) Execute(ctx *cli.FFSContext) error {
	client, session, err := a.initDeviceClient(ctx)
	if err != nil {
		return err
	}
	devices, err := client.ListDevices(ctx, session)
	if err != nil {
		return err
	}
	target, err := findDevice(devices, a.Target, syncclient.CommandOpenURI)
	if err != nil {
		return err
	}

	if err := client.SendTab(ctx, session, target, a.URL, a.Title); err != nil {
		return errorx.Decorate(err, "failed to send tab to '"+a.Target+"'")
	}
	ctx.PrintPrimaryOutput(fmt.Sprintf("Sent to '%s'", a.Target))
	return nil
}

type CLIArgumentsTabsClose struct {
	URL    string
	Target string

	CLIArgumentsDevicesUtil
}

func NewCLIArgumentsTabsClose() *CLIArgumentsTabsClose {
	return &CLIArgumentsTabsClose{}
}

func (a *CLIArgumentsTabsClose) Mode() cli.Mode {
	return cli.ModeTabsClose
}

func (a *CLIArgumentsTabsClose) PositionArgCount() (*int, *int) {
	return langext.Ptr(2), langext.Ptr(2)
}

func (a *CLIArgumentsTabsClose) AvailableOutputFormats() []cli.OutputFormat {
	return []cli.OutputFormat{cli.OutputFormatText}
}

func (a *CLIArgumentsTabsClose) ShortHelp() [][]string {
	return [][]string{
		{"ffsclient tabs close <url> <device>", "Close an open tab on a device"},
	}
}

func (a *CLIArgumentsTabsClose) FullHelp() []string {
	return []string{
		"$> ffsclient tabs close <url> <device>",
		"",
		"Ask a device to close the tab with exactly this url.",
		"",
		"A device is an id, a name, or a unique part of a name (case-insensitive), see `ffsclient devices`",
	}
}

func (a *CLIArgumentsTabsClose) Init(positionalArgs []string, optionArgs []cli.ArgumentTuple) error {
	a.URL = positionalArgs[0]
	a.Target = positionalArgs[1]
	if err := validateTabURL(a.URL); err != nil {
		return err
	}
	for _, arg := range optionArgs {
		return fferr.DirectOutput.New("Unknown argument: " + arg.Key)
	}
	return nil
}

func (a *CLIArgumentsTabsClose) Execute(ctx *cli.FFSContext) error {
	client, session, err := a.initDeviceClient(ctx)
	if err != nil {
		return err
	}
	devices, err := client.ListDevices(ctx, session)
	if err != nil {
		return err
	}
	target, err := findDevice(devices, a.Target, syncclient.CommandCloseURI)
	if err != nil {
		return err
	}

	if err := client.CloseTabs(ctx, session, target, []string{a.URL}); err != nil {
		return fferr.NewDirectOutput(consts.ExitcodeError, "failed to close tab on '"+a.Target+"': "+err.Error())
	}
	ctx.PrintPrimaryOutput(fmt.Sprintf("Asked '%s' to close the tab", a.Target))
	return nil
}
