package web

// Template data for each page.

type serverRole struct {
	Name string
	Role string
}

type userView struct {
	Email string
	Roles []serverRole
}

type dashboardData struct {
	OperatorEmail  string
	BuildID        string
	Users          []userView
	Selected       userView
	HasSelection   bool
	SuccessMessage string
	ServerNames    []string
	AvailableRoles []string
	DummyMode      bool
	// StandardRolesOK is true when every configured role exists on every server.
	StandardRolesOK bool
}

type serverMissingRoles struct {
	Name    string
	Missing []string
}

type standardRolesData struct {
	OperatorEmail string
	BuildID       string
	Servers       []serverMissingRoles
	StandardRoles []string
	SQL           string
	ApplyToken    string
	DummyMode     bool
}

type previewRow struct {
	Server   string
	Current  string
	Proposed string
}

type sqlPreview struct {
	Server string
	Code   string
	Note   string
}

type previewData struct {
	OperatorEmail string
	BuildID       string
	Title         string
	Description   string
	Email         string
	Rows          []previewRow
	SQL           []sqlPreview
	ApplyPath     string
	ApplyToken    string
	ApplyDanger   bool
	BackURL       string
	HideCurrent   bool
	DummyMode     bool
}

type applyErrorData struct {
	OperatorEmail string
	BuildID       string
	Email         string
	Summary       string
	Error         string
	BackURL       string
}

type deleteConfirmationData struct {
	OperatorEmail string
	BuildID       string
	Email         string
	BackURL       string
	DummyMode     bool
}

type addUserData struct {
	OperatorEmail  string
	BuildID        string
	LocalPart      string
	UserDomain     string
	Error          string
	ServerRoles    []serverRole
	AvailableRoles []string
	DummyMode      bool
}

type signInFailedData struct {
	ProviderName string
	HasSignOut   bool
}
