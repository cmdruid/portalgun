package tunnel

// redSession and blueSession hold the two ends' state. They are declared here
// so that the contract in tunnel.go compiles; their fields are the
// implementation's to choose.
type redSession struct{}

type blueSession struct{}
