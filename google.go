package main

import (
	"context"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"golang.org/x/oauth2/jwt"
	"google.golang.org/api/admin/directory/v1"
	"google.golang.org/api/option"
	"strings"
)

func createAdminService(sec *gsecrets) (*admin.Service, error) {
	// create httpclient and server
	key := []byte(strings.ReplaceAll(sec.Private, `\n`, "\n"))
	conf := &jwt.Config{
		Email:      sec.Email,
		PrivateKey: key,
		Scopes: []string{
			"https://www.googleapis.com/auth/admin.directory.user",
		},
		TokenURL: google.JWTTokenURL,
		Subject:  "api-access@bucknell.edu",
	}
	client := conf.Client(oauth2.NoContext)
	ctx := context.Background()
	server, err := admin.NewService(ctx, option.WithHTTPClient(client))
	if err != nil {
		return &admin.Service{}, err
	}

	return server, nil
}

func updateLocation(svc *admin.Service, userkey, location string) error {
	// grab user information first
	u, err := svc.Users.Get(userkey).Do()
	if err != nil {
		return err
	}

	// update location where primary is true
	if u.Organizations == nil {
		// return early if no organization
		return nil
	}
	for _, o := range u.Organizations.([]interface{}) {
		if o.(map[string]interface{})["primary"] == true {
			o.(map[string]interface{})["location"] = location
		}
	}

	// update user with new organization
	_, err = svc.Users.Update(userkey, &admin.User{
		Organizations: u.Organizations,
	}).Do()
	if err != nil {
		return err
	}

	return nil
}
