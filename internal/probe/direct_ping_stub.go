//go:build !windows

package probe

func MeasureDirect(targetIP string, tcpPort int, srcLocalIP string, count int) *PingStats {
	return nil
}
