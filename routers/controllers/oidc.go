package controllers

import (
	"net/http"

	"github.com/cloudreve/Cloudreve/v4/pkg/serializer"
	"github.com/cloudreve/Cloudreve/v4/service/user"
	"github.com/gin-gonic/gin"
)

// RegisterOIDC adds the optional sign-in client, separate from Cloudreve's
// OAuth provider routes. Password, passkey and WebDAV entry points stay local.
func RegisterOIDC(session *gin.RouterGroup) {
	login := user.NewOIDCLogin()
	routes := session.Group("oidc", func(c *gin.Context) {
		c.Header("Cache-Control", "private, no-store")
		c.Header("Referrer-Policy", "no-referrer")
	})
	routes.GET("status", func(c *gin.Context) {
		c.JSON(http.StatusOK, serializer.Response{Data: gin.H{"enabled": login != nil}})
	})
	if login == nil {
		return
	}

	routes.GET("start", func(c *gin.Context) {
		target, err := login.Start(c)
		if err != nil {
			target = "/session?oidc=error"
		}
		c.Redirect(http.StatusSeeOther, target)
	})
	routes.GET("callback", func(c *gin.Context) {
		if err := login.Callback(c); err != nil {
			c.Redirect(http.StatusSeeOther, "/session?oidc=error")
			return
		}
		c.Redirect(http.StatusSeeOther, "/session?oidc=finish")
	})
	routes.POST("finish", func(c *gin.Context) {
		u, ticket, err := login.Finish(c)
		completeLogin(c, u, ticket, err)
	}, UserIssueToken)
}
