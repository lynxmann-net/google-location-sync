package main

import (
	"crypto/tls"
	"fmt"
	"github.com/go-ldap/ldap/v3"
)

type ldapGetGroupListInput struct {
	Group string
}

type ldapGetGroupListOutput struct {
	Members []string
}

type ldapGetUserInput struct {
	Dn string
}

type ldapGetUserOutput struct {
	Attributes map[string]string
}

func ldapConnection(cfg *config, adsecret *adsecrets) (*ldap.Conn, error) {
	conn, err := ldap.DialTLS(
		"tcp",
		fmt.Sprintf("%s:%s", cfg.LDAPHost, cfg.LDAPPort),
		&tls.Config{
			ServerName: cfg.LDAPHost,
		})
	if err != nil {
		return conn, err
	}
	err = conn.Bind(adsecret.BindDN, adsecret.BindPass)
	if err != nil {
		return conn, err
	}

	return conn, nil
}

func ldapGetGroupList(conn *ldap.Conn, in *ldapGetGroupListInput) (*ldapGetGroupListOutput, error) {
	var ret ldapGetGroupListOutput

	request := ldap.NewSearchRequest(
		"cn=users,dc=bucknell,dc=edu",
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		fmt.Sprintf("(cn=%s)", in.Group),
		[]string{},
		nil,
	)
	sr, err := conn.SearchWithPaging(request, 100)
	if err != nil {
		return &ret, err
	}

	ret.Members = []string{}
	for _, attrib := range sr.Entries[0].Attributes {
		if attrib.Name == "member" {
			for _, val := range attrib.Values {
				ret.Members = append(ret.Members, val)
			}
		}
	}

	return &ret, nil
}

func ldapGetUser(conn *ldap.Conn, in *ldapGetUserInput) (*ldapGetUserOutput, error) {
	var ret ldapGetUserOutput
	ret.Attributes = make(map[string]string, 0)

	request := ldap.NewSearchRequest(
		in.Dn,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"(&)",
		[]string{},
		nil,
	)
	sr, err := conn.SearchWithPaging(request, 100)
	if err != nil {
		return &ret, err
	}

	if len(sr.Entries) == 0 {
		return &ret, fmt.Errorf("no results found")
	}
	for _, attrib := range sr.Entries[0].Attributes {
		for _, val := range attrib.Values {
			ret.Attributes[attrib.Name] = val
			break
		}
	}

	return &ret, nil
}
