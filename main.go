package main

import (
	"encoding/json"
	"fmt"
	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/session"
	"github.com/aws/aws-sdk-go/service/dynamodb"
	"github.com/aws/aws-sdk-go/service/secretsmanager"
	"github.com/go-ldap/ldap/v3"
	"google.golang.org/api/admin/directory/v1"
	"log"
	"sync"
)

type config struct {
	LDAPHost string
	LDAPPort string
	ADGroups []*string
}

type adsecrets struct {
	BindDN   string `json:"BINDDN"`
	BindPass string `json:"BINDPASS"`
}

type gsecrets struct {
	Email   string `json:"GSUITE_EMAIL"`
	Private string `json:"GSUITE_PRIVATE"`
}

func getConfig(sess *session.Session) (*config, error) {
	var ret config

	svc := dynamodb.New(sess)
	items, err := svc.GetItem(&dynamodb.GetItemInput{
		TableName: aws.String("sysops-scheduled-ecs-tasks"),
		Key: map[string]*dynamodb.AttributeValue{
			"configKey": &dynamodb.AttributeValue{
				S: aws.String("google-location-sync"),
			},
		},
	})
	if err != nil {
		return &ret, err
	}
	for _, v := range []string{"LDAPHost", "LDAPPort", "ADGroups"} {
		if _, ok := items.Item[v]; !ok {
			return &ret, fmt.Errorf("%s missing", v)
		}
	}

	ret.LDAPHost = aws.StringValue(items.Item["LDAPHost"].S)
	ret.LDAPPort = aws.StringValue(items.Item["LDAPPort"].S)
	ret.ADGroups = items.Item["ADGroups"].SS

	return &ret, nil
}

func getSecrets(sess *session.Session) (*adsecrets, *gsecrets, error) {
	var s adsecrets
	var g gsecrets

	svc := secretsmanager.New(sess)
	input := &secretsmanager.GetSecretValueInput{
		SecretId: aws.String("sysops/scheduled-ecs-tasks/lit-systemsro"),
	}
	result, err := svc.GetSecretValue(input)
	if err != nil {
		return &s, &g, err
	}
	err = json.Unmarshal(
		[]byte(aws.StringValue(result.SecretString)),
		&s,
	)
	if err != nil {
		return &s, &g, err
	}
	input = &secretsmanager.GetSecretValueInput{
		SecretId: aws.String("sysops/scheduled-ecs-tasks/gsuite"),
	}
	result, err = svc.GetSecretValue(input)
	if err != nil {
		return &s, &g, err
	}
	err = json.Unmarshal(
		[]byte(aws.StringValue(result.SecretString)),
		&g,
	)
	if err != nil {
		return &s, &g, err
	}

	return &s, &g, nil
}

func worker(conn *ldap.Conn, svc *admin.Service, wg *sync.WaitGroup, jobs <-chan string, errors chan<- error) {
	for j := range jobs {
		// grab LDAP attributes
		out, err := ldapGetUser(conn, &ldapGetUserInput{
			Dn: j,
		})
		if err != nil {
			errors <- fmt.Errorf("[%s] %s", j, err.Error())
		}

		// update location
		err = updateLocation(svc,
			out.Attributes["userPrincipalName"],
			out.Attributes["physicalDeliveryOfficeName"],
		)
		if err != nil {
			errors <- fmt.Errorf("[%s] %s", j, err.Error())
		}
		wg.Done()
	}
}

func main() {
	log.Println("starting google-location-sync")
	sess := session.Must(session.NewSession(&aws.Config{
		Region: aws.String("us-east-1"),
	}))

	// get config
	log.Println("get config")
	cfg, err := getConfig(sess)
	if err != nil {
		log.Fatal(err)
	}

	// get secrets
	log.Println("get secrets")
	adsecret, gsecret, err := getSecrets(sess)
	if err != nil {
		log.Fatal(err)
	}

	// create Google admin service
	log.Println("create Google admin")
	svc, err := createAdminService(gsecret)
	if err != nil {
		log.Fatal(err)
	}

	// create LDAP connection
	log.Println("create LDAP connection")
	conn, err := ldapConnection(cfg, adsecret)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	// gather list of users
	log.Printf("get list of users")
	users := []string{}
	for _, adgroup := range cfg.ADGroups {
		grp, err := ldapGetGroupList(conn, &ldapGetGroupListInput{
			Group: aws.StringValue(adgroup),
		})
		if err != nil {
			log.Fatal(err)
		}
		users = append(users, grp.Members...)
	}
	log.Printf("got %d users", len(users))

	// make worker channels
	jobs := make(chan string, len(users))
	errors := make(chan error, len(users))
	var wg sync.WaitGroup

	// run workers
	for w := 1; w <= 5; w++ {
		log.Printf("starting worker %d", w)
		go worker(conn, svc, &wg, jobs, errors)
	}
	for _, dn := range users {
		jobs <- dn
		wg.Add(1)
	}
	close(jobs)
	wg.Wait()

	// check errors
	errlen := len(errors)
	for t := 0; t < errlen; t++ {
		log.Printf("%v", <-errors)
	}

	log.Println("finished google-location-sync")
}
