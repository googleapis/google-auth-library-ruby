# Copyright 2015 Google, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

spec_dir = File.expand_path File.join(File.dirname(__FILE__))
$LOAD_PATH.unshift spec_dir
$LOAD_PATH.uniq!

require "googleauth"
require "googleauth/web_user_authorizer"
require "uri"
require "multi_json"
require "spec_helper"
require "rack"

describe Google::Auth::WebUserAuthorizer do
  include TestHelpers

  let(:client_id) { Google::Auth::ClientId.new "testclient", "notasecret" }
  let(:scope) { %w[email profile] }
  let(:token_store) { DummyTokenStore.new }
  let :authorizer do
    Google::Auth::WebUserAuthorizer.new client_id, scope, token_store
  end

  describe "#get_authorization_url" do
    let :env do
      Rack::MockRequest.env_for(
        "http://example.com:8080/test",
        "REMOTE_ADDR" => "10.10.10.10"
      )
    end
    let(:request) { Rack::Request.new env }
    
    it "should raise InitializationError if request is nil" do
      expect { authorizer.get_authorization_url }.to raise_error do |error|
        expect(error).to be_a(Google::Auth::InitializationError)
        expect(error.message).to eq("Request is required.")
      end
    end
    
    it "should raise InitializationError if session is nil" do
      req_without_session = double("request", session: nil)
      expect { authorizer.get_authorization_url(request: req_without_session) }.to raise_error do |error|
        expect(error).to be_a(Google::Auth::InitializationError)
        expect(error.message).to eq("Sessions must be enabled")
      end
    end
    
    it "should include current url in state" do
      url = authorizer.get_authorization_url request: request
      expect(url).to match(
        %r{%22current_uri%22:%22http://example.com:8080/test%22}
      )
    end

    it "should allow adding custom state key-value pairs" do
      url = authorizer.get_authorization_url request: request, state: { james: "bond", kind: 1 }
      expect(url).to match(%r{%22james%22:%22bond%22})
      expect(url).to match(%r{%22kind%22:1})
    end

    it "should include request forgery token in state" do
      expect(SecureRandom).to receive(:base64).and_return("aGVsbG8=")
      url = authorizer.get_authorization_url request: request
      expect(url).to match(/%22session_id%22:%22aGVsbG8=%22/)
    end

    it "should include request forgery token in session" do
      expect(SecureRandom).to receive(:base64).and_return("aGVsbG8=")
      authorizer.get_authorization_url request: request
      expect(request.session["g-xsrf-token"]).to eq "aGVsbG8="
    end

    it "should resolve callback against base URL" do
      url = authorizer.get_authorization_url request: request
      expect(url).to match(
        %r{redirect_uri=http://example.com:8080/oauth2callback}
      )
    end

    it "should allow overriding the current URL" do
      url = authorizer.get_authorization_url(
        request:     request,
        redirect_to: "/foo"
      )
      expect(url).to match %r{%22current_uri%22:%22/foo%22}
    end

    it "should pass through login hint" do
      url = authorizer.get_authorization_url(
        request:    request,
        login_hint: "user@example.com"
      )
      expect(url).to match(/login_hint=user@example.com/)
    end

    it "should include code_challenge and code_challenge_method" do
      authorizer.code_verifier = Google::Auth::WebUserAuthorizer.generate_code_verifier
      url = authorizer.get_authorization_url(request: request)
      expect(url).to match(/code_challenge=/)
      expect(url).to match(/code_challenge_method=S256/)
    end
  end

  shared_examples "handles callback" do
    let :token_json do
      JSON.generate("access_token" => "1/abc123",
                     "token_type"   => "Bearer",
                     "expires_in"   => 3600)
    end

    before :example do
      stub_request(:post, "https://oauth2.googleapis.com/token")
        .to_return(body:    token_json,
                   status:  200,
                   headers: { "Content-Type" => "application/json" })
    end

    let :env do
      Rack::MockRequest.env_for(
        "http://example.com:8080/oauth2callback?code=authcode&"\
        "state=%7B%22current_uri%22%3A%22%2Ffoo%22%2C%22"\
        "session_id%22%3A%22abc%22%7D",
        "REMOTE_ADDR" => "10.10.10.10"
      )
    end
    let(:request) { Rack::Request.new env }

    before :example do
      request.session["g-xsrf-token"] = "abc"
    end

    it "should return credentials when valid code present" do
      expect(credentials).to be_instance_of(
        Google::Auth::UserRefreshCredentials
      )
    end

    it "should return next URL to redirect to" do
      expect(next_url).to eq "/foo"
    end

    it "should fail with AuthorizationError with detailed information if xrsf token in session and does not match request" do
      request.session["g-xsrf-token"] = "123"
      expect { credentials }.to raise_error do |error|
        expect(error).to be_a(Google::Auth::AuthorizationError)
        expect(error.message).to match(/State token does not match expected value/)
        expect(error.credential_type_name).to eq("Google::Auth::WebUserAuthorizer")
        expect(error.principal).to eq(:web_user_authorization)
      end
    end
  end

  shared_examples "validates callback state token" do
    let :token_json do
      JSON.generate("access_token" => "1/abc123",
                    "token_type"   => "Bearer",
                    "expires_in"   => 3600)
    end

    before :example do
      stub_request(:post, "https://oauth2.googleapis.com/token")
        .to_return(body:    token_json,
                   status:  200,
                   headers: { "Content-Type" => "application/json" })
    end

    def build_callback_request params:, session_token: :omit, rack_env: {}
      query = URI.encode_www_form params
      env = Rack::MockRequest.env_for(
        "http://example.com:8080/oauth2callback?#{query}",
        { "REMOTE_ADDR" => "10.10.10.10" }.merge(rack_env)
      )
      req = Rack::Request.new env
      req.session["g-xsrf-token"] = session_token unless session_token == :omit
      req
    end

    def expect_authorization_error message = "State token does not match expected value"
      expect { credentials }.to raise_error do |error|
        expect(error).to be_a(Google::Auth::AuthorizationError)
        expect(error.message).to eq(message)
        expect(error.credential_type_name).to eq("Google::Auth::WebUserAuthorizer")
        expect(error.principal).to eq(:web_user_authorization)
      end
      expect(WebMock).not_to have_requested(:post, "https://oauth2.googleapis.com/token")
      expect(token_store.load("user1")).to be_nil
    end

    context "when session has no token and callback has no state parameter" do
      let(:request) { build_callback_request params: { "code" => "authcode" } }

      it "raises AuthorizationError without requesting a token" do
        expect_authorization_error
      end
    end

    context "when session has no token and state JSON omits session_id" do
      let :request do
        build_callback_request(
          params: {
            "code"  => "authcode",
            "state" => JSON.generate("current_uri" => "/foo")
          }
        )
      end

      it "raises AuthorizationError without requesting a token" do
        expect_authorization_error
      end
    end

    context "when session has a token and callback has no state parameter" do
      let(:request) { build_callback_request params: { "code" => "authcode" }, session_token: "abc" }

      it "raises AuthorizationError without requesting a token" do
        expect_authorization_error
      end
    end

    context "when session and callback state both have empty-string tokens" do
      let :request do
        build_callback_request(
          params: {
            "code"  => "authcode",
            "state" => JSON.generate("current_uri" => "/foo", "session_id" => "")
          },
          session_token: ""
        )
      end

      it "raises AuthorizationError without requesting a token" do
        expect_authorization_error
      end
    end

    {
      "number" => 123,
      "array"  => ["abc"],
      "object" => { "id" => "abc" },
      "null"   => nil
    }.each do |type_name, value|
      context "when callback session_id is a JSON #{type_name} with a string session token" do
        let :request do
          build_callback_request(
            params: {
              "code"  => "authcode",
              "state" => JSON.generate("current_uri" => "/foo", "session_id" => value)
            },
            session_token: "abc"
          )
        end

        it "raises AuthorizationError without requesting a token" do
          expect_authorization_error
        end
      end

      context "when callback session_id and session token are both a JSON #{type_name}" do
        let :request do
          build_callback_request(
            params: {
              "code"  => "authcode",
              "state" => JSON.generate("current_uri" => "/foo", "session_id" => value)
            },
            session_token: value
          )
        end

        it "raises AuthorizationError without requesting a token" do
          expect_authorization_error
        end
      end
    end

    context "when session token and callback state token have different lengths" do
      let :request do
        build_callback_request(
          params: {
            "code"  => "authcode",
            "state" => JSON.generate("current_uri" => "/foo", "session_id" => "abc")
          },
          session_token: "abcd"
        )
      end

      it "raises AuthorizationError without requesting a token" do
        expect_authorization_error
      end
    end

    context "when session token and callback state token differ in byte size with equal char length" do
      let :request do
        build_callback_request(
          params: {
            "code"  => "authcode",
            "state" => JSON.generate("current_uri" => "/foo", "session_id" => "a")
          },
          session_token: "\u00e9"
        )
      end

      it "raises AuthorizationError without requesting a token" do
        expect_authorization_error
      end
    end

    context "when code is missing and state token is absent" do
      let(:request) { build_callback_request params: {} }

      it "raises missing code AuthorizationError before checking state token" do
        expect_authorization_error "Missing authorization code in request"
      end
    end

    context "when error is present and state token is absent" do
      let(:request) { build_callback_request params: { "code" => "authcode", "error" => "access_denied" } }

      it "raises callback error AuthorizationError before checking state token" do
        expect_authorization_error "Authorization error: access_denied"
      end
    end

    context "when callback follows get_authorization_url" do
      let :request do
        init_env = Rack::MockRequest.env_for(
          "http://example.com:8080/test",
          "REMOTE_ADDR" => "10.10.10.10"
        )
        init_request = Rack::Request.new init_env
        auth_url = authorizer.get_authorization_url request: init_request, redirect_to: "/foo"
        state_param = URI.decode_www_form(URI.parse(auth_url).query).assoc("state")[1]

        callback_query = URI.encode_www_form("code" => "authcode", "state" => state_param)
        callback_env = Rack::MockRequest.env_for(
          "http://example.com:8080/oauth2callback?#{callback_query}",
          "REMOTE_ADDR"  => "10.10.10.10",
          "rack.session" => init_request.session
        )
        Rack::Request.new callback_env
      end

      it "returns credentials and redirects to the requested URL" do
        expect(credentials).to be_instance_of(Google::Auth::UserRefreshCredentials)
        expect(next_url).to eq("/foo")
        expect(WebMock).to have_requested(:post, "https://oauth2.googleapis.com/token").once
      end
    end
  end
  

  describe "#handle_auth_callback" do
    let(:result) { authorizer.handle_auth_callback "user1", request }
    let(:credentials) { result[0] }
    let(:next_url) { result[1] }

    it_behaves_like "handles callback"
    it_behaves_like "validates callback state token" do
      # Only handle_auth_callback can reach the state check without a session.
      # The deferred flow stores the callback state in the session first.
      context "when the request has no session" do
        let :request do
          build_callback_request(
            params: {
              "code"  => "authcode",
              "state" => JSON.generate("current_uri" => "/foo", "session_id" => "abc")
            },
            rack_env: { "rack.session" => nil }
          )
        end

        it "raises AuthorizationError without requesting a token" do
          expect_authorization_error
        end
      end
    end
    
    context "when code is missing from request" do
      let :env do
        Rack::MockRequest.env_for(
          "http://example.com:8080/oauth2callback?"\
          "state=%7B%22current_uri%22%3A%22%2Ffoo%22%2C%22"\
          "session_id%22%3A%22abc%22%7D",
          "REMOTE_ADDR" => "10.10.10.10"
        )
      end
      
      let(:request) { Rack::Request.new env }
      
      before :example do
        request.session["g-xsrf-token"] = "abc"
      end
      
      it "should fail with AuthorizationError with detailed information" do
        expect { authorizer.handle_auth_callback "user1", request }.to raise_error do |error|
          expect(error).to be_a(Google::Auth::AuthorizationError)
          expect(error.message).to match(/Missing authorization code in request/)
          expect(error.credential_type_name).to eq("Google::Auth::WebUserAuthorizer")
          expect(error.principal).to eq(:web_user_authorization)
        end
      end
    end
    
    context "when error is present in callback state" do
      let :env do
        Rack::MockRequest.env_for(
          "http://example.com:8080/oauth2callback?error=access_denied&code=authcode&"\
          "state=%7B%22current_uri%22%3A%22%2Ffoo%22%2C%22"\
          "session_id%22%3A%22abc%22%7D",
          "REMOTE_ADDR" => "10.10.10.10"
        )
      end
      
      let(:request) { Rack::Request.new env }
      
      before :example do
        request.session["g-xsrf-token"] = "abc"
      end
      
      it "should fail with AuthorizationError with detailed information" do
        expect { authorizer.handle_auth_callback "user1", request }.to raise_error do |error|
          expect(error).to be_a(Google::Auth::AuthorizationError)
          expect(error.message).to match(/Authorization error: access_denied/)
          expect(error.credential_type_name).to eq("Google::Auth::WebUserAuthorizer")
          expect(error.principal).to eq(:web_user_authorization)
        end
      end
    end
  end

  describe "#handle_auth_callback_deferred and #get_credentials" do
    let :next_url do
      Google::Auth::WebUserAuthorizer.handle_auth_callback_deferred request
    end

    let :credentials do
      next_url
      authorizer.get_credentials "user1", request
    end

    it_behaves_like "handles callback"
    it_behaves_like "validates callback state token"
    
    context "when code is missing from request" do
      let :env do
        Rack::MockRequest.env_for(
          "http://example.com:8080/oauth2callback?"\
          "state=%7B%22current_uri%22%3A%22%2Ffoo%22%2C%22"\
          "session_id%22%3A%22abc%22%7D",
          "REMOTE_ADDR" => "10.10.10.10"
        )
      end
      
      let(:request) { Rack::Request.new env }
      
      before :example do
        request.session["g-xsrf-token"] = "abc"
        Google::Auth::WebUserAuthorizer.handle_auth_callback_deferred request
      end
      
      it "should fail with AuthorizationError with detailed information" do
        expect { authorizer.get_credentials "user1", request }.to raise_error do |error|
          expect(error).to be_a(Google::Auth::AuthorizationError)
          expect(error.message).to match(/Missing authorization code in request/)
          expect(error.credential_type_name).to eq("Google::Auth::WebUserAuthorizer")
          expect(error.principal).to eq(:web_user_authorization)
        end
      end
    end
    
    context "when error is present in callback state" do
      let :env do
        Rack::MockRequest.env_for(
          "http://example.com:8080/oauth2callback?error=access_denied&code=authcode&"\
          "state=%7B%22current_uri%22%3A%22%2Ffoo%22%2C%22"\
          "session_id%22%3A%22abc%22%7D",
          "REMOTE_ADDR" => "10.10.10.10"
        )
      end
      
      let(:request) { Rack::Request.new env }
      
      before :example do
        request.session["g-xsrf-token"] = "abc"
        Google::Auth::WebUserAuthorizer.handle_auth_callback_deferred request
      end
      
      it "should fail with AuthorizationError with detailed information" do
        expect { authorizer.get_credentials "user1", request }.to raise_error do |error|
          expect(error).to be_a(Google::Auth::AuthorizationError)
          expect(error.message).to match(/Authorization error: access_denied/)
          expect(error.credential_type_name).to eq("Google::Auth::WebUserAuthorizer")
          expect(error.principal).to eq(:web_user_authorization)
        end
      end
    end
  end
end
