package cmd

// The handler kinds a hooks.yaml can declare register themselves when their
// package is imported.
import (
	_ "github.com/cerberauth/iamigrate/pkg/hooks/amqp"
	_ "github.com/cerberauth/iamigrate/pkg/hooks/email"
	_ "github.com/cerberauth/iamigrate/pkg/hooks/eventbridge"
	_ "github.com/cerberauth/iamigrate/pkg/hooks/eventgrid"
	_ "github.com/cerberauth/iamigrate/pkg/hooks/kafka"
	_ "github.com/cerberauth/iamigrate/pkg/hooks/nats"
	_ "github.com/cerberauth/iamigrate/pkg/hooks/pubsub"
	_ "github.com/cerberauth/iamigrate/pkg/hooks/servicebus"
	_ "github.com/cerberauth/iamigrate/pkg/hooks/slack"
	_ "github.com/cerberauth/iamigrate/pkg/hooks/sns"
	_ "github.com/cerberauth/iamigrate/pkg/hooks/sqs"
	_ "github.com/cerberauth/iamigrate/pkg/hooks/teams"
)
