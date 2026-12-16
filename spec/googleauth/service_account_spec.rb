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

require "fakefs/safe"
require "fileutils"
require "jwt"
require "multi_json"
require "openssl"
require "spec_helper"
require "tmpdir"
require "os"

require "apply_auth_examples"
require "googleauth"
require "googleauth/service_account"
require "googleauth/service_account_jwt_header"
require "service_account/jwt_header_auth_examples"

include Google::Auth::CredentialsLoader

describe Google::Auth::ServiceAccountCredentials do
  ServiceAccountCredentials = Google::Auth::ServiceAccountCredentials
  ServiceAccountJwtHeaderCredentials =
    Google::Auth::ServiceAccountJwtHeaderCredentials

  let(:client_email) { "app@developer.gserviceaccount.com" }
  let :cred_json do
    {
      private_key_id:   "a_private_key_id",
      private_key:      @key.to_pem,
      client_email:     client_email,
      client_id:        "app.apps.googleusercontent.com",
      type:             "service_account",
      project_id:       "a_project_id",
      quota_project_id: "b_project_id"
    }
  end
  let :cred_json_with_universe_domain do
    universe_data = { universe_domain: "myuniverse.com" }
    cred_json.merge universe_data
  end

  before :example do
    @key = OpenSSL::PKey::RSA.new 2048
    @client = ServiceAccountCredentials.make_creds(
      json_key_io: StringIO.new(cred_json_text),
      scope:       "https://www.googleapis.com/auth/userinfo.profile"
    )
    @non_gdu_client = ServiceAccountCredentials.make_creds(
      json_key_io: StringIO.new(cred_json_text_with_universe_domain),
      scope:       "https://www.googleapis.com/auth/userinfo.profile"
    )
    @id_client = ServiceAccountCredentials.make_creds(
      json_key_io:     StringIO.new(cred_json_text),
      target_audience: "https://pubsub.googleapis.com/"
    )
  end

  def make_auth_stubs opts
    body_fields =
      if opts[:access_token]
        { "access_token" => opts[:access_token], "token_type" => "Bearer", "expires_in" => 3600 }
      elsif opts[:id_token]
        { "id_token" => opts[:id_token] }
      else
        raise "Expected access_token or id_token"
      end
    body = JSON.generate body_fields
    blk = proc do |request|
      params = Addressable::URI.form_unencode request.body
      claim, _header = JWT.decode(params.assoc("assertion").last,
                                  @key.public_key, true,
                                  algorithm: "RS256")
      !opts[:id_token] || claim["target_audience"] == "https://pubsub.googleapis.com/"
    end
    stub_request(:post, "https://www.googleapis.com/oauth2/v4/token")
      .with(body: hash_including(
        "grant_type" => "urn:ietf:params:oauth:grant-type:jwt-bearer"
      ), &blk)
      .to_return(body:    body,
                 status:  200,
                 headers: { "Content-Type" => "application/json" })
  end

  def cred_json_text
    JSON.generate cred_json
  end

  def cred_json_text_with_universe_domain
    JSON.generate cred_json_with_universe_domain
  end

  it_behaves_like "apply/apply! are OK"

  it "raises an error if the credential type is not service_account" do
    cred_json[:type] = "authorized_user"
    expect do
      ServiceAccountCredentials.make_creds(
        json_key_io: StringIO.new(JSON.generate(cred_json))
      )
    end.to raise_error(
      Google::Auth::InitializationError,
      "The provided credentials were not of type 'service_account'. " \
      "Instead, the type was 'authorized_user'."
    )
  end

  it "succeeds if the credential type is missing (uses default)" do
    key_without_type = cred_json.reject { |k, _| k == :type }
    expect do
      ServiceAccountCredentials.make_creds(
        json_key_io: StringIO.new(JSON.generate(key_without_type))
      )
    end.not_to raise_error
  end

  it "raises InitializationError when credentials are missing" do
    expect do
      ServiceAccountCredentials.make_creds(
        scope: "https://www.googleapis.com/auth/userinfo.profile"
      )
    end.to raise_error(Google::Auth::InitializationError, /Missing required field/)
  end

  it "raises InitializationError when json_key_io is passed a String instead of an IO object" do
    expect do
      ServiceAccountCredentials.make_creds(
        json_key_io: cred_json_text
      )
    end.to raise_error(Google::Auth::InitializationError, "Expected an IO object for json_key_io")
  end

  it "warns when unrecognized options are provided" do
    expect do
      ServiceAccountCredentials.make_creds(
        json_key_io: StringIO.new(cred_json_text),
        scopes: ["https://www.googleapis.com/auth/userinfo.profile"]
      )
    end.to output(/Ignoring unrecognized option\(s\) for ServiceAccountCredentials: :scopes/).to_stderr
  end

  it "warns when string key option names are provided" do
    expect do
      ServiceAccountCredentials.make_creds(
        json_key_io: StringIO.new(cred_json_text),
        "scope" => ["https://www.googleapis.com/auth/userinfo.profile"]
      )
    end.to output(/Ignoring unrecognized option\(s\) for ServiceAccountCredentials: "scope"/).to_stderr
  end

  it "warns when an unrecognized option has a nil value" do
    expect do
      ServiceAccountCredentials.make_creds(
        json_key_io: StringIO.new(cred_json_text),
        universe_domain: nil
      )
    end.to output(/Ignoring unrecognized option\(s\) for ServiceAccountCredentials: :universe_domain/).to_stderr
  end

  it "keeps VALID_MAKE_CREDS_OPTIONS accessible for backwards compatibility" do
    expect(ServiceAccountCredentials.constants(false)).to include(:VALID_MAKE_CREDS_OPTIONS)
    expect(ServiceAccountCredentials::VALID_MAKE_CREDS_OPTIONS).to include(:json_key_io, :scope)
  end

  describe ".unescape" do
    it "returns nil when given nil" do
      expect(ServiceAccountCredentials.unescape(nil)).to be_nil
    end

    it "unescapes newlines and surrounding quotes" do
      expect(ServiceAccountCredentials.unescape("\"line1\\nline2\"")).to eq("line1\nline2")
    end
  end

  describe "universe_domain" do
    it "defaults to googleapis" do
      expect(@client.universe_domain).to eq("googleapis.com")
    end

    it "reads a custom domain" do
      expect(@non_gdu_client.universe_domain).to eq("myuniverse.com")
    end

    it "supports setting the universe_domain" do
      @client.universe_domain = "myuniverse.com"
      expect(@client.universe_domain).to eq("myuniverse.com")
    end

    it "defaults to googleapis.com when initialized directly with no args, nil, or universe_domain: nil" do
      expect(ServiceAccountCredentials.new.universe_domain).to eq("googleapis.com")
      expect(ServiceAccountCredentials.new(nil).universe_domain).to eq("googleapis.com")
      expect(ServiceAccountCredentials.new(universe_domain: nil).universe_domain).to eq("googleapis.com")
    end

    it "uses a self-signed JWT for direct .new without token_credential_uri (omitted or nil universe_domain)" do
      [{}, { universe_domain: nil }].each do |ud_opts|
        creds = ServiceAccountCredentials.new(
          {
            scope:       "https://www.googleapis.com/auth/cloud-platform",
            issuer:      client_email,
            signing_key: @key
          }.merge(ud_opts)
        )
        expect(creds.universe_domain).to eq("googleapis.com")
        expect(creds.enable_self_signed_jwt?).to eq(true)

        headers = {}
        creds.apply!(headers)
        expect(headers[:authorization]).to start_with("Bearer ")
        expect(WebMock).not_to have_requested(:any, /.*/)
      end
    end

    it "uses OAuth2 for direct .new when token_credential_uri is set and universe_domain is omitted" do
      creds = ServiceAccountCredentials.new(
        token_credential_uri: ServiceAccountCredentials::TOKEN_CRED_URI,
        audience:             ServiceAccountCredentials::TOKEN_CRED_URI,
        scope:                "https://www.googleapis.com/auth/cloud-platform",
        issuer:               client_email,
        signing_key:          @key
      )
      expect(creds.universe_domain).to eq("googleapis.com")
      expect(creds.enable_self_signed_jwt?).to eq(false)

      id_creds = ServiceAccountCredentials.new(
        target_audience: "https://pubsub.googleapis.com/",
        issuer:          client_email,
        signing_key:     @key
      )
      expect(id_creds.universe_domain).to eq("googleapis.com")
      expect(id_creds.enable_self_signed_jwt?).to eq(false)
    end

    it "normalizes nil to googleapis.com via setter, update!, update_token!, and duplicate" do
      @non_gdu_client.universe_domain = nil
      expect(@non_gdu_client.universe_domain).to eq("googleapis.com")

      @non_gdu_client.universe_domain = "myuniverse.com"
      @non_gdu_client.update!(universe_domain: nil)
      expect(@non_gdu_client.universe_domain).to eq("googleapis.com")

      @non_gdu_client.universe_domain = "myuniverse.com"
      @non_gdu_client.update_token!(universe_domain: nil)
      expect(@non_gdu_client.universe_domain).to eq("googleapis.com")

      @non_gdu_client.universe_domain = "myuniverse.com"
      expect(@non_gdu_client.duplicate(universe_domain: nil).universe_domain).to eq("googleapis.com")
    end

    it "preserves enable_self_signed_jwt when omitted from update!" do
      creds = ServiceAccountCredentials.make_creds(
        json_key_io:            StringIO.new(cred_json_text),
        scope:                  "https://www.googleapis.com/auth/cloud-platform",
        enable_self_signed_jwt: true
      )
      expect(creds.enable_self_signed_jwt?).to eq(true)

      creds.update!(universe_domain: nil)
      expect(creds.enable_self_signed_jwt?).to eq(true)

      creds.update!(project_id: "updated-project")
      expect(creds.enable_self_signed_jwt?).to eq(true)
    end

    it "omits GDU token_credential_uri and audience defaults in make_creds for non-default universes" do
      expect(@client.token_credential_uri.to_s).to eq(ServiceAccountCredentials::TOKEN_CRED_URI)
      expect(@client.audience).to eq(ServiceAccountCredentials::TOKEN_CRED_URI)
      expect(@non_gdu_client.token_credential_uri).to be_nil
      expect(@non_gdu_client.audience).to be_nil
    end

    ["", false].each do |edge_domain|
      it "permits #{edge_domain.inspect} universe_domain for self-signed JWT apply! while failing closed on OAuth flows" do
        creds = ServiceAccountCredentials.make_creds(
          json_key_io: StringIO.new(JSON.generate(cred_json.merge(universe_domain: edge_domain))),
          scope:       "https://www.googleapis.com/auth/cloud-platform"
        )
        expect(creds.universe_domain).to eq(edge_domain)

        headers = {}
        creds.apply!(headers)
        expect(headers[:authorization]).to start_with("Bearer ")
        expect(WebMock).not_to have_requested(:any, /.*/)

        expect(creds).not_to receive(:sleep)
        expect { creds.fetch_access_token! }.to raise_error(Google::Auth::CredentialsError) do |error|
          expect(error.credential_type_name).to eq("Google::Auth::ServiceAccountCredentials")
          expect(error.principal).to eq(client_email)
        end
        expect(WebMock).not_to have_requested(:any, /.*/)
      end

      it "rejects #{edge_domain.inspect} universe_domain combined with target_audience" do
        expect do
          ServiceAccountCredentials.make_creds(
            json_key_io:     StringIO.new(JSON.generate(cred_json.merge(universe_domain: edge_domain))),
            target_audience: "https://svc.example.com"
          )
        end.to raise_error(Google::Auth::InitializationError, /target_audience is not supported/)
      end
    end
  end

  describe "non-default universe OAuth 2.0 guards" do
    let(:tpc_target_audience) { "https://svc.myuniverse.com" }

    describe "eager InitializationError for target_audience in non-default universes" do
      it "rejects make_creds with target_audience for TPC JSON" do
        expect do
          ServiceAccountCredentials.make_creds(
            json_key_io:     StringIO.new(cred_json_text_with_universe_domain),
            target_audience: tpc_target_audience
          )
        end.to raise_error(Google::Auth::InitializationError, /target_audience.*myuniverse\.com/)
      end

      it "rejects make_creds with target_audience even when a custom non-GDU token_credential_uri is set" do
        expect do
          ServiceAccountCredentials.make_creds(
            json_key_io:          StringIO.new(cred_json_text_with_universe_domain),
            target_audience:      tpc_target_audience,
            token_credential_uri: "https://oauth2.myuniverse.com/token",
            audience:             "https://oauth2.myuniverse.com/token"
          )
        end.to raise_error(Google::Auth::InitializationError, /target_audience.*myuniverse\.com/)
      end

      it "rejects empty-string target_audience in non-default universes" do
        expect do
          ServiceAccountCredentials.make_creds(
            json_key_io:     StringIO.new(cred_json_text_with_universe_domain),
            target_audience: ""
          )
        end.to raise_error(Google::Auth::InitializationError, /target_audience.*myuniverse\.com/)

        expect do
          ServiceAccountCredentials.new(universe_domain: "myuniverse.com", target_audience: "")
        end.to raise_error(Google::Auth::InitializationError, /target_audience.*myuniverse\.com/)

        expect { @non_gdu_client.target_audience = "" }
          .to raise_error(Google::Auth::InitializationError, /target_audience.*myuniverse\.com/)
      end

      it "rejects direct initialize with symbol or string keys" do
        expect do
          ServiceAccountCredentials.new(
            universe_domain: "myuniverse.com",
            target_audience: tpc_target_audience
          )
        end.to raise_error(Google::Auth::InitializationError, /target_audience.*myuniverse\.com/)

        expect do
          ServiceAccountCredentials.new(
            "universe_domain" => "myuniverse.com",
            "target_audience" => tpc_target_audience
          )
        end.to raise_error(Google::Auth::InitializationError, /target_audience.*myuniverse\.com/)
      end

      it "rejects Google::Auth.get_application_default with target_audience for TPC JSON" do
        original_env = ENV[ENV_VAR]
        Dir.mktmpdir do |dir|
          key_path = File.join dir, "tpc_sa.json"
          File.write key_path, cred_json_text_with_universe_domain
          ENV[ENV_VAR] = key_path
          expect do
            Google::Auth.get_application_default(nil, target_audience: tpc_target_audience)
          end.to raise_error(Google::Auth::InitializationError, /target_audience.*myuniverse\.com/)
        end
      ensure
        ENV[ENV_VAR] = original_env
      end

      it "rejects Google::Auth::Credentials subclass with option or class-level target_audience for TPC JSON" do
        id_token_creds_class = Class.new(Google::Auth::Credentials) do
          self.scope = nil
        end

        expect do
          id_token_creds_class.new(
            cred_json_with_universe_domain,
            target_audience: tpc_target_audience
          )
        end.to raise_error(Google::Auth::InitializationError, /target_audience.*myuniverse\.com/)

        class_level_aud_creds = Class.new(Google::Auth::Credentials) do
          self.scope = nil
          self.target_audience = "https://svc.myuniverse.com"
        end

        expect do
          class_level_aud_creds.new(cred_json_with_universe_domain)
        end.to raise_error(Google::Auth::InitializationError, /target_audience.*myuniverse\.com/)
      end

      it "rejects standalone universe_domain= without mutating the object" do
        expect { @id_client.universe_domain = "myuniverse.com" }
          .to raise_error(Google::Auth::InitializationError, /target_audience.*myuniverse\.com/)
        expect(@id_client.universe_domain).to eq("googleapis.com")
      end

      it "rejects standalone target_audience= without mutating the object" do
        expect { @non_gdu_client.target_audience = tpc_target_audience }
          .to raise_error(Google::Auth::InitializationError, /target_audience.*myuniverse\.com/)
        expect(@non_gdu_client.target_audience).to be_nil
      end

      it "rejects update! atomically without mutating other fields (symbol and string keys)" do
        original_scope = @id_client.scope
        original_project_id = @id_client.project_id
        original_quota_project_id = @id_client.quota_project_id

        expect do
          @id_client.update!(
            universe_domain:        "myuniverse.com",
            project_id:             "mutated-project",
            quota_project_id:       "mutated-quota-project",
            enable_self_signed_jwt: true,
            scope:                  "https://www.googleapis.com/auth/cloud-platform"
          )
        end.to raise_error(Google::Auth::InitializationError, /target_audience.*myuniverse\.com/)

        expect do
          @id_client.update!("universe_domain" => "myuniverse.com", "project_id" => "mutated-project")
        end.to raise_error(Google::Auth::InitializationError, /target_audience.*myuniverse\.com/)

        expect(@id_client.universe_domain).to eq("googleapis.com")
        expect(@id_client.project_id).to eq(original_project_id)
        expect(@id_client.quota_project_id).to eq(original_quota_project_id)
        expect(@id_client.instance_variable_get(:@enable_self_signed_jwt)).to eq(false)
        expect(@id_client.scope).to eq(original_scope)
      end

      it "does not leave a forbidden (non-default universe, target_audience) state when super raises in update!" do
        @id_client.id_token = "cached-gdu-id-token"
        @id_client.expires_at = Time.now + 3600

        expect do
          @id_client.update!(
            universe_domain: "myuniverse.com",
            target_audience: nil,
            scope:           ["invalid scope with spaces"]
          )
        end.to raise_error(ArgumentError, /space/)

        expect(@id_client.universe_domain).to eq("myuniverse.com")
        expect(@id_client.target_audience).to be_nil
        expect(@id_client.enable_self_signed_jwt?).to eq(true)
      end

      it "rejects update_token! atomically without mutating token fields (symbol and string keys)" do
        original_access_token = @id_client.access_token
        original_id_token = @id_client.id_token
        original_expires_at = @id_client.expires_at

        expect do
          @id_client.update_token!(
            access_token:    "mutated-access-token",
            id_token:        "mutated-id-token",
            expires_in:      3600,
            universe_domain: "myuniverse.com"
          )
        end.to raise_error(Google::Auth::InitializationError, /target_audience.*myuniverse\.com/)

        expect do
          @id_client.update_token!("access_token" => "mutated", "universe_domain" => "myuniverse.com")
        end.to raise_error(Google::Auth::InitializationError, /target_audience.*myuniverse\.com/)

        expect(@id_client.universe_domain).to eq("googleapis.com")
        expect(@id_client.access_token).to eq(original_access_token)
        expect(@id_client.id_token).to eq(original_id_token)
        expect(@id_client.expires_at).to eq(original_expires_at)
      end

      it "rejects duplicate when resulting state combines target_audience with non-default universe" do
        expect { @id_client.duplicate(universe_domain: "myuniverse.com") }
          .to raise_error(Google::Auth::InitializationError, /target_audience.*myuniverse\.com/)
        expect { @non_gdu_client.duplicate(target_audience: tpc_target_audience) }
          .to raise_error(Google::Auth::InitializationError, /target_audience.*myuniverse\.com/)
      end

      it "allows valid combined transitions via update!, duplicate, and resetting universe_domain to nil" do
        @id_client.update!(
          universe_domain: "myuniverse.com",
          target_audience: nil,
          scope:           "https://www.googleapis.com/auth/cloud-platform"
        )
        expect(@id_client.universe_domain).to eq("myuniverse.com")
        expect(@id_client.target_audience).to be_nil

        gdu_id_client = ServiceAccountCredentials.make_creds(
          json_key_io:     StringIO.new(cred_json_text),
          target_audience: "https://pubsub.googleapis.com/"
        )
        tpc_dup = gdu_id_client.duplicate(
          universe_domain: "myuniverse.com",
          target_audience: nil,
          scope:           "https://www.googleapis.com/auth/cloud-platform"
        )
        expect(tpc_dup.universe_domain).to eq("myuniverse.com")
        expect(tpc_dup.target_audience).to be_nil

        # Reverse combined transition: (TPC, nil) -> (GDU, target_audience)
        gdu_dup = @non_gdu_client.duplicate(
          universe_domain: "googleapis.com",
          target_audience: "https://pubsub.googleapis.com/",
          scope:           nil
        )
        expect(gdu_dup.universe_domain).to eq("googleapis.com")
        expect(gdu_dup.target_audience).to eq("https://pubsub.googleapis.com/")

        @non_gdu_client.update!(
          universe_domain: "googleapis.com",
          target_audience: "https://pubsub.googleapis.com/",
          scope:           nil
        )
        expect(@non_gdu_client.universe_domain).to eq("googleapis.com")
        expect(@non_gdu_client.target_audience).to eq("https://pubsub.googleapis.com/")
        # Note: token_credential_uri/audience omitted in TPC make_creds remain nil until explicitly set
        expect(@non_gdu_client.token_credential_uri).to be_nil
        expect(@non_gdu_client.audience).to be_nil
      end
    end

    describe "operational CredentialsError guards" do
      def assert_fails_closed_without_retries creds
        refresh_notified = false
        creds.on_refresh { refresh_notified = true }
        [:fetch_access_token, :fetch_access_token!, :refresh!, :generate_access_token_request, :to_jwt].each do |meth|
          expected_op = meth == :refresh! ? "fetch_access_token!" : meth.to_s
          expect(creds).not_to receive(:sleep)
          expect { creds.public_send(meth) }.to raise_error(
            Google::Auth::CredentialsError,
            /#{Regexp.escape expected_op}.*myuniverse\.com/
          ) do |error|
            expect(error.credential_type_name).to eq("Google::Auth::ServiceAccountCredentials")
            expect(error.principal).to eq(client_email)
          end
        end
        expect(refresh_notified).to eq(false)
        expect(WebMock).not_to have_requested(:any, /.*/)
      end

      it "fails closed with zero retries on TPC ServiceAccountCredentials" do
        assert_fails_closed_without_retries @non_gdu_client
      end

      it "fails closed even when a custom non-GDU token_credential_uri is configured" do
        custom_tpc_client = ServiceAccountCredentials.make_creds(
          json_key_io:          StringIO.new(cred_json_text_with_universe_domain),
          scope:                "https://www.googleapis.com/auth/cloud-platform",
          token_credential_uri: "https://oauth2.myuniverse.com/token",
          audience:             "https://oauth2.myuniverse.com/token"
        )
        assert_fails_closed_without_retries custom_tpc_client
      end

      it "fails closed on Google::Auth::Credentials#client while keeping updater_proc self-signed JWT working" do
        wrapped_creds = Google::Auth::Credentials.new(
          cred_json_with_universe_domain,
          scope: "https://www.googleapis.com/auth/cloud-platform"
        )
        expect(wrapped_creds.universe_domain).to eq("myuniverse.com")

        headers = wrapped_creds.updater_proc.call({})
        expect(headers[:authorization]).to start_with("Bearer ")
        token = headers[:authorization].sub(/^Bearer /, "")
        payload, _header = JWT.decode(token, @key.public_key, true, algorithm: "RS256")
        expect(payload["iss"]).to eq(client_email)
        expect(payload["scope"]).to eq("https://www.googleapis.com/auth/cloud-platform")
        expect(WebMock).not_to have_requested(:any, /.*/)

        assert_fails_closed_without_retries wrapped_creds.client
      end

      it "keeps ImpersonatedServiceAccountCredentials working with TPC ServiceAccountCredentials" do
        impersonation_url =
          "https://iamcredentials.myuniverse.com/v1/projects/-/serviceAccounts/target@myuniverse.iam.gserviceaccount.com:generateAccessToken"
        impersonation_stub = stub_request(:post, impersonation_url)
                             .with(headers: { "Authorization" => /\ABearer / })
                             .to_return(
                               status:  200,
                               body:    JSON.generate(
                                 accessToken: "impersonated-tpc-token",
                                 expireTime:  (Time.now.utc + 3600).iso8601
                               ),
                               headers: { "Content-Type" => "application/json" }
                             )

        impersonated = Google::Auth::ImpersonatedServiceAccountCredentials.new(
          base_credentials:  @non_gdu_client,
          impersonation_url: impersonation_url,
          scope:             "https://www.googleapis.com/auth/cloud-platform"
        )
        headers = {}
        impersonated.apply!(headers)
        expect(headers[:authorization]).to eq("Bearer impersonated-tpc-token")
        expect(impersonation_stub).to have_been_requested.once
      end

      it "preserves GDU to_jwt and generate_access_token_request behavior" do
        expect(@client.to_jwt).to be_a(String)
        params = @client.generate_access_token_request
        expect(params["grant_type"]).to eq("urn:ietf:params:oauth:grant-type:jwt-bearer")
        expect(params["assertion"]).to be_a(String)
      end
    end
  end

  context "when scope is nil" do
    before :example do
      @client.scope = nil
    end

    it_behaves_like "jwt header auth"
  end

  context "when enable_self_signed_jwt is set with aud" do
    before :example do
      @client.scope = nil
      @client.instance_variable_set(:@enable_self_signed_jwt, true)
    end

    it_behaves_like "jwt header auth"
  end

  context "when enable_self_signed_jwt is set with scope" do
    before :example do
      @client.scope = ['scope/1', 'scope/2']
      @client.instance_variable_set(:@enable_self_signed_jwt, true)
    end

    it_behaves_like "jwt header auth", nil
  end

  context "when the universe domain is not google default" do
    before :example do
      @client.universe_domain = "myuniverse.com"
      @client.scope = ['scope/1', 'scope/2']
    end

    it_behaves_like "jwt header auth", nil
  end

  context "when target_audience is set" do
    it "retrieves an ID token with expiration" do
      expiry_time = 1608886800
      header = {
        alg: "RS256",
        kid: "1234567890123456789012345678901234567890",
        typ: "JWT"
      }
      payload = {
        aud: "http://www.example.com",
        azp: "67890",
        email: "googleapis-test@developer.gserviceaccount.com",
        email_verified: true,
        exp: expiry_time,
        iat: expiry_time - 3600,
        iss: "https://accounts.google.com",
        sub: "12345"
      }
      id_token = "#{Base64.urlsafe_encode64 JSON.dump header}.#{Base64.urlsafe_encode64 JSON.dump payload}.xxxxx"
      stub = make_auth_stubs id_token: id_token
      @id_client.fetch_access_token!
      expect(stub).to have_been_requested.once
      expect(@id_client.id_token).to eq(id_token)
      expect(@id_client.expires_at.to_i).to eq(expiry_time)
    end
  end

  describe "#from_env" do
    before :example do
      @var_name = ENV_VAR
      @credential_vars = [
        ENV_VAR, PRIVATE_KEY_VAR, CLIENT_EMAIL_VAR, ACCOUNT_TYPE_VAR
      ]
      @original_env_vals = {}
      @credential_vars.each { |var| @original_env_vals[var] = ENV[var] }
      ENV[ACCOUNT_TYPE_VAR] = cred_json[:type]

      @scope = "https://www.googleapis.com/auth/userinfo.profile"
      @clz = ServiceAccountCredentials
    end

    after :example do
      @credential_vars.each { |var| ENV[var] = @original_env_vals[var] }
    end

    it "returns nil if the GOOGLE_APPLICATION_CREDENTIALS is unset" do
      ENV.delete @var_name unless ENV[@var_name].nil?
      expect(ServiceAccountCredentials.from_env(@scope)).to be_nil
    end

    it "returns nil if the GOOGLE_APPLICATION_CREDENTIALS is empty" do
      ENV[@var_name] = ""
      expect(ServiceAccountCredentials.from_env(@scope)).to be_nil
    end

    it "fails if the GOOGLE_APPLICATION_CREDENTIALS path does not exist" do
      ENV.delete @var_name unless ENV[@var_name].nil?
      expect(ServiceAccountCredentials.from_env(@scope)).to be_nil
      Dir.mktmpdir do |dir|
        key_path = File.join dir, "does-not-exist"
        ENV[@var_name] = key_path
        expect { @clz.from_env @scope }.to raise_error Google::Auth::InitializationError
      end
    end

    it "succeeds when the GOOGLE_APPLICATION_CREDENTIALS file is valid" do
      Dir.mktmpdir do |dir|
        key_path = File.join dir, "my_cert_file"
        FileUtils.mkdir_p File.dirname(key_path)
        File.write key_path, cred_json_text
        ENV[@var_name] = key_path
        expect(@clz.from_env(@scope)).to_not be_nil
      end
    end

    it "succeeds when GOOGLE_PRIVATE_KEY and GOOGLE_CLIENT_EMAIL env vars are"\
      " valid" do
      ENV[PRIVATE_KEY_VAR] = cred_json[:private_key]
      ENV[CLIENT_EMAIL_VAR] = cred_json[:client_email]
      expect(@clz.from_env(@scope)).to_not be_nil
    end

    it "sets project_id when the PROJECT_ID_VAR env var is set" do
      ENV[PRIVATE_KEY_VAR] = cred_json[:private_key]
      ENV[CLIENT_EMAIL_VAR] = cred_json[:client_email]
      ENV[PROJECT_ID_VAR] = cred_json[:project_id]
      ENV[ENV_VAR] = nil
      credentials = @clz.from_env @scope
      expect(credentials.project_id).to eq(cred_json[:project_id])
    end

    it "succeeds when GOOGLE_PRIVATE_KEY is escaped" do
      escaped_key = cred_json[:private_key].gsub "\n", '\n'
      ENV[PRIVATE_KEY_VAR] = "\"#{escaped_key}\""
      ENV[CLIENT_EMAIL_VAR] = cred_json[:client_email]
      expect(@clz.from_env(@scope)).to_not be_nil
    end

    it "propagates default_connection option" do
      ENV[PRIVATE_KEY_VAR] = cred_json[:private_key]
      ENV[CLIENT_EMAIL_VAR] = cred_json[:client_email]
      connection = Faraday.new headers: { "User-Agent" => "hello" }
      creds = @clz.from_env @scope, default_connection: connection
      expect(creds.build_default_connection).to be connection
    end
  end

  describe "#from_well_known_path" do
    before :example do
      @home = ENV["HOME"]
      @app_data = ENV["APPDATA"]
      @scope = "https://www.googleapis.com/auth/userinfo.profile"
      @known_path = WELL_KNOWN_PATH
      @clz = ServiceAccountCredentials
    end

    after :example do
      ENV["HOME"] = @home unless @home == ENV["HOME"]
      ENV["APPDATA"] = @app_data unless @app_data == ENV["APPDATA"]
    end

    it "is nil if no file exists" do
      ENV["HOME"] = File.dirname __FILE__
      expect(ServiceAccountCredentials.from_well_known_path(@scope)).to be_nil
    end

    it "successfully loads the file when it is present" do
      Dir.mktmpdir do |dir|
        key_path = File.join dir, ".config", @known_path
        key_path = File.join dir, WELL_KNOWN_PATH if OS.windows?
        FileUtils.mkdir_p File.dirname(key_path)
        File.write key_path, cred_json_text
        ENV["HOME"] = dir
        ENV["APPDATA"] = dir
        expect(@clz.from_well_known_path(@scope)).to_not be_nil
      end
    end

    it "successfully sets project_id when file is present" do
      Dir.mktmpdir do |dir|
        key_path = File.join dir, ".config", @known_path
        key_path = File.join dir, WELL_KNOWN_PATH if OS.windows?
        FileUtils.mkdir_p File.dirname(key_path)
        File.write key_path, cred_json_text
        ENV["HOME"] = dir
        ENV["APPDATA"] = dir
        credentials = @clz.from_well_known_path @scope
        expect(credentials.project_id).to eq(cred_json[:project_id])
        expect(credentials.quota_project_id).to eq(cred_json[:quota_project_id])
      end
    end

    it "propagates default_connection option" do
      Dir.mktmpdir do |dir|
        key_path = File.join dir, ".config", @known_path
        key_path = File.join dir, WELL_KNOWN_PATH if OS.windows?
        FileUtils.mkdir_p File.dirname(key_path)
        File.write key_path, cred_json_text
        ENV["HOME"] = dir
        ENV["APPDATA"] = dir
        connection = Faraday.new headers: { "User-Agent" => "hello" }
        creds = @clz.from_well_known_path @scope, default_connection: connection
        expect(creds.build_default_connection).to be connection
      end
    end
  end

  describe "#from_system_default_path" do
    before :example do
      @scope = "https://www.googleapis.com/auth/userinfo.profile"
      @program_data = ENV["ProgramData"]
      @prefix = OS.windows? ? "/etc/Google/Auth/" : "/etc/google/auth/"
      @path = File.join @prefix, CREDENTIALS_FILE_NAME
      @clz = ServiceAccountCredentials
    end

    after :example do
      ENV["ProgramData"] = @program_data
    end

    it "is nil if no file exists" do
      FakeFS do
        expect(ServiceAccountCredentials.from_system_default_path(@scope))
          .to be_nil
      end
    end

    it "successfully loads the file when it is present" do
      FakeFS do
        ENV["ProgramData"] = "/etc"
        FileUtils.mkdir_p File.dirname(@path)
        File.write @path, cred_json_text
        expect(@clz.from_system_default_path(@scope)).to_not be_nil
        File.delete @path
      end
    end

    it "propagates default_connection option" do
      FakeFS do
        ENV["ProgramData"] = "/etc"
        FileUtils.mkdir_p File.dirname(@path)
        File.write @path, cred_json_text
        connection = Faraday.new headers: { "User-Agent" => "hello" }
        creds = @clz.from_system_default_path @scope, default_connection: connection
        expect(creds.build_default_connection).to be connection
        File.delete @path
      end
    end
  end
   
  describe "duplicates" do
    before :example do
      @clz = ServiceAccountCredentials
      @base_creds = @clz.make_creds(
         json_key_io: StringIO.new(cred_json_text), 
         scope: ["https://www.googleapis.com/auth/cloud-platform"]
      )
      @creds = @base_creds.duplicate
    end

    it "should duplicate the scope" do
      expect(@creds.scope).to eq ["https://www.googleapis.com/auth/cloud-platform"]
      expect(@creds.duplicate(scope: ["https://www.googleapis.com/auth/devstorage.read_only"]).scope).to eq ["https://www.googleapis.com/auth/devstorage.read_only"]
    end

    it "should duplicate the project_id" do
      expect(@creds.project_id).to eq "a_project_id"
      expect(@creds.duplicate(project_id: "test-project-id-2").project_id).to eq "test-project-id-2"
    end

    it "should duplicate the quota_project_id" do
      expect(@creds.quota_project_id).to eq "b_project_id"
      expect(@creds.duplicate(quota_project_id: "test-quota-project-id-2").quota_project_id).to eq "test-quota-project-id-2"
    end

    it "should duplicate the enable_self_signed_jwt" do
      expect(@creds.enable_self_signed_jwt?).to eq false
      expect(@creds.duplicate(enable_self_signed_jwt: true).enable_self_signed_jwt?).to eq true
    end
  end

  describe "#regional_access_boundary_url" do
    it "returns the correct URL" do
      expect(@client.regional_access_boundary_url).to eq(
        "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/app@developer.gserviceaccount.com/allowedLocations"
      )
    end
  end
end
