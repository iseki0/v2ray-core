package v4

import (
	"github.com/golang/protobuf/proto"

	"github.com/v2fly/v2ray-core/v5/infra/conf/cfgcommon"
	"github.com/v2fly/v2ray-core/v5/proxy/anytls"
)

type AnyTLSClientConfig struct {
	Address                  *cfgcommon.Address `json:"address"`
	Port                     uint32             `json:"port"`
	Password                 string             `json:"password"`
	Level                    uint32             `json:"level"`
	IdleSessionCheckInterval uint32             `json:"idleSessionCheckInterval"`
	IdleSessionTimeout       uint32             `json:"idleSessionTimeout"`
	MinIdleSession           uint32             `json:"minIdleSession"`
}

func (c *AnyTLSClientConfig) Build() (proto.Message, error) {
	if c.Address == nil {
		return nil, newError("AnyTLS server address is required")
	}
	config := &anytls.ClientConfig{
		Address:                  c.Address.Build(),
		Port:                     c.Port,
		Password:                 c.Password,
		Level:                    c.Level,
		IdleSessionCheckInterval: c.IdleSessionCheckInterval,
		IdleSessionTimeout:       c.IdleSessionTimeout,
		MinIdleSession:           c.MinIdleSession,
	}
	if err := anytls.Validate(config); err != nil {
		return nil, err
	}
	return config, nil
}
