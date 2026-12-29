# Copyright 2024 Google, Inc.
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

require "googleauth/impersonated_service_account"
require "open3"
require "rbconfig"
require "tempfile"
require_relative "../spec_helper"

describe Google::Auth::ImpersonatedServiceAccountCredentials do
 
  describe ".make_creds with json_key_io" do
    let(:key) { OpenSSL::PKey::RSA.new 2048 }

    let(:authorized_user_json) do
      {
        "type": "authorized_user",
        "client_id": "client_id",
        "client_secret": "client_secret",
        "refresh_token": "refresh_token"
      }
    end

    let(:service_account_json) do
      {
        "type": "service_account",
        "private_key": key.to_pem,
        "client_email": "client_email",
        "scope": "https://www.googleapis.com/auth/iam"
      }
    end

    let(:impersonated_json) do
      {
        "type": "impersonated_service_account",
        "service_account_impersonation_url": impersonation_url,
        "scopes": ["scope1"],
        "source_credentials": source_credentials_json
      }
    end

    context "with authorized_user source credentials" do
      let(:source_credentials_json) { authorized_user_json }

      it "creates credentials with UserRefreshCredentials as source" do
        creds = Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
          json_key_io: StringIO.new(JSON.generate(impersonated_json))
        )

        expect(creds).to be_a(Google::Auth::ImpersonatedServiceAccountCredentials)
        expect(creds.source_credentials).to be_a(Google::Auth::UserRefreshCredentials)
        expect(creds.impersonation_url).to eq(impersonation_url)
        expect(creds.scope).to eq(["scope1"])
      end
    end

    context "with service_account source credentials" do
      let(:source_credentials_json) { service_account_json }

      it "creates credentials with ServiceAccountCredentials as source" do
        creds = Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
          json_key_io: StringIO.new(JSON.generate(impersonated_json))
        )

        expect(creds).to be_a(Google::Auth::ImpersonatedServiceAccountCredentials)
        expect(creds.source_credentials).to be_a(Google::Auth::ServiceAccountCredentials)
        expect(creds.impersonation_url).to eq(impersonation_url)
        expect(creds.scope).to eq(["scope1"])
      end
    end

    context "with recursive impersonated_service_account source credentials" do
      let(:recursive_impersonated_json) do
        {
          "type": "impersonated_service_account",
          "service_account_impersonation_url": impersonation_url,
          "scopes": ["scope1"],
          "source_credentials": {
            "type": "impersonated_service_account"
          }
        }
      end

      it "raises a runtime error" do
        expect {
          Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
            json_key_io: StringIO.new(JSON.generate(recursive_impersonated_json))
          )
        }.to raise_error(Google::Auth::InitializationError, /Source credentials can't be of type.*use delegates/)
      end
    end

    context "scope handling" do
      let(:source_credentials_json) { authorized_user_json }

      it "uses scope from JSON if not provided in options" do
        creds = Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
          json_key_io: StringIO.new(JSON.generate(impersonated_json))
        )
        expect(creds.scope).to eq(["scope1"])
      end

      it "uses scope from options if provided" do
        creds = Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
          json_key_io: StringIO.new(JSON.generate(impersonated_json)),
          scope: ["scope2"]
        )
        expect(creds.scope).to eq(["scope2"])
      end
    end

    context "universe_domain handling" do
      let(:external_account_identity_pool_json) do
        {
          "type": "external_account",
          "audience": "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/POOL_ID/providers/PROVIDER_ID",
          "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
          "token_url": "https://sts.myuniverse.com/v1/token",
          "credential_source": {
            "url": "https://idp.example.com/subject-token"
          }
        }
      end

      let(:external_account_aws_json) do
        {
          "type": "external_account",
          "audience": "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/POOL_ID/providers/PROVIDER_ID",
          "subject_token_type": "urn:ietf:params:aws:token-type:aws4_request",
          "token_url": "https://sts.myuniverse.com/v1/token",
          "credential_source": {
            "environment_id": "aws1",
            "regional_cred_verification_url": "https://sts.{region}.amazonaws.com?Action=GetCallerIdentity&Version=2011-06-15"
          }
        }
      end

      let(:external_account_pluggable_json) do
        {
          "type": "external_account",
          "audience": "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/POOL_ID/providers/PROVIDER_ID",
          "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
          "token_url": "https://sts.myuniverse.com/v1/token",
          "credential_source": {
            "executable": {
              "command": "/fake/external/executable"
            }
          }
        }
      end

      let(:source_credentials_json) { external_account_identity_pool_json }

      it "defaults to googleapis.com when universe_domain is omitted everywhere" do
        creds = Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
          json_key_io: StringIO.new(JSON.generate(impersonated_json))
        )
        expect(creds.universe_domain).to eq("googleapis.com")
        expect(creds.source_credentials.universe_domain).to eq("googleapis.com")
      end

      it "propagates top-level universe_domain to external_account IdentityPoolCredentials" do
        json = impersonated_json.merge("universe_domain": "myuniverse.com")
        creds = Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
          json_key_io: StringIO.new(JSON.generate(json))
        )
        expect(creds.universe_domain).to eq("myuniverse.com")
        expect(creds.source_credentials.universe_domain).to eq("myuniverse.com")
        expect(creds.duplicate.universe_domain).to eq("myuniverse.com")
      end

      it "propagates top-level universe_domain to external_account AwsCredentials" do
        json = impersonated_json.merge(
          "universe_domain": "myuniverse.com",
          "source_credentials": external_account_aws_json
        )
        creds = Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
          json_key_io: StringIO.new(JSON.generate(json))
        )
        expect(creds.source_credentials).to be_a(Google::Auth::ExternalAccount::AwsCredentials)
        expect(creds.universe_domain).to eq("myuniverse.com")
        expect(creds.source_credentials.universe_domain).to eq("myuniverse.com")
      end

      it "propagates top-level universe_domain to external_account PluggableAuthCredentials" do
        json = impersonated_json.merge(
          "universe_domain": "myuniverse.com",
          "source_credentials": external_account_pluggable_json
        )
        creds = Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
          json_key_io: StringIO.new(JSON.generate(json))
        )
        expect(creds.source_credentials).to be_a(Google::Auth::ExternalAccount::PluggableAuthCredentials)
        expect(creds.universe_domain).to eq("myuniverse.com")
        expect(creds.source_credentials.universe_domain).to eq("myuniverse.com")
      end

      it "propagates top-level universe_domain to service_account source credentials" do
        json = impersonated_json.merge(
          "universe_domain": "myuniverse.com",
          "source_credentials": service_account_json
        )
        creds = Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
          json_key_io: StringIO.new(JSON.generate(json))
        )
        expect(creds.source_credentials).to be_a(Google::Auth::ServiceAccountCredentials)
        expect(creds.universe_domain).to eq("myuniverse.com")
        expect(creds.source_credentials.universe_domain).to eq("myuniverse.com")
      end

      it "inherits source_credentials universe_domain when top-level universe_domain is omitted" do
        json = impersonated_json.merge(
          "source_credentials": external_account_identity_pool_json.merge("universe_domain": "myuniverse.com")
        )
        creds = Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
          json_key_io: StringIO.new(JSON.generate(json))
        )
        expect(creds.universe_domain).to eq("myuniverse.com")
      end

      it "inherits source_credentials universe_domain when top-level universe_domain is nil" do
        json = impersonated_json.merge(
          "universe_domain": nil,
          "source_credentials": external_account_identity_pool_json.merge("universe_domain": "myuniverse.com")
        )
        creds = Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
          json_key_io: StringIO.new(JSON.generate(json))
        )
        expect(creds.universe_domain).to eq("myuniverse.com")
      end

      it "succeeds when top-level and source_credentials universe_domain match" do
        json = impersonated_json.merge(
          "universe_domain": "myuniverse.com",
          "source_credentials": external_account_identity_pool_json.merge("universe_domain": "myuniverse.com")
        )
        creds = Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
          json_key_io: StringIO.new(JSON.generate(json))
        )
        expect(creds.universe_domain).to eq("myuniverse.com")
      end

      it "raises InitializationError when top-level and source_credentials universe_domain conflict" do
        json = impersonated_json.merge(
          "universe_domain": "myuniverse.com",
          "source_credentials": external_account_identity_pool_json.merge("universe_domain": "googleapis.com")
        )
        expect do
          Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
            json_key_io: StringIO.new(JSON.generate(json))
          )
        end.to raise_error(Google::Auth::InitializationError, /does not match/)

        reverse_json = impersonated_json.merge(
          "universe_domain": "googleapis.com",
          "source_credentials": external_account_identity_pool_json.merge("universe_domain": "myuniverse.com")
        )
        expect do
          Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
            json_key_io: StringIO.new(JSON.generate(reverse_json))
          )
        end.to raise_error(Google::Auth::InitializationError, /does not match/)
      end

      it "raises InitializationError when top-level universe_domain is empty or non-string" do
        ["", false, 123].each do |invalid_domain|
          json = impersonated_json.merge("universe_domain": invalid_domain)
          expect do
            Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
              json_key_io: StringIO.new(JSON.generate(json))
            )
          end.to raise_error(Google::Auth::InitializationError, /Invalid universe_domain/)
        end
      end

      it "preserves top-level universe_domain when loaded via DefaultCredentials.make_creds" do
        require "googleauth/default_credentials"
        json = impersonated_json.merge("universe_domain": "myuniverse.com")
        creds = Google::Auth::DefaultCredentials.make_creds(
          json_key_io: StringIO.new(JSON.generate(json))
        )
        expect(creds).to be_a(Google::Auth::ImpersonatedServiceAccountCredentials)
        expect(creds.universe_domain).to eq("myuniverse.com")
        expect(creds.source_credentials.universe_domain).to eq("myuniverse.com")
      end
    end

    context "option validation" do
      let(:source_credentials_json) { authorized_user_json }

      it "does not warn for recognized JSON options" do
        connection = Faraday.new
        builder = -> {}
        expect do
          Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
            json_key_io: StringIO.new(JSON.generate(impersonated_json)),
            scope: ["scope2"],
            default_connection: connection
          )
          Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
            json_key_io: StringIO.new(JSON.generate(impersonated_json)),
            connection_builder: builder
          )
        end.not_to output.to_stderr
      end

      it "warns for unrecognized JSON options" do
        [
          [:impersonation_url, impersonation_url, /:impersonation_url/],
          [:universe_domain, "example.com", /:universe_domain/],
          [:universe_domain, nil, /:universe_domain/],
          ["scope", ["scope2"], /"scope"/]
        ].each do |key, value, pattern|
          expect do
            Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
              :json_key_io => StringIO.new(JSON.generate(impersonated_json)),
              key => value
            )
          end.to output(
            /Ignoring unrecognized option\(s\) for ImpersonatedServiceAccountCredentials: #{pattern.source}/
          ).to_stderr
        end
      end

      it "raises InitializationError without warning when json_key_io is combined with base_credentials or source_credentials" do
        [
          { base_credentials: double("BaseCredentials") },
          { source_credentials: double("SourceCredentials") }
        ].each do |conflict_opt|
          expect do
            expect do
              Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
                conflict_opt.merge(json_key_io: StringIO.new(JSON.generate(impersonated_json)))
              )
            end.to raise_error(Google::Auth::InitializationError)
          end.not_to output.to_stderr
        end
      end
    end
  end
 
  let(:impersonation_url) {"https://iamcredentials.example.com/v1/projects/-/serviceAccounts/test:generateAccessToken"}

  def make_auth_stubs opts
    body_fields = { "token_type" => "Bearer", "expires_in" => 3600 }
    body_fields["accessToken"] = opts[:access_token]
    body_fields["expireTime"] = opts[:expireTime]
    body = JSON.generate body_fields
    stub_request(:post, impersonation_url)
      .with(headers: { "Authorization" => "Bearer source_token" })
      .to_return(body:    body,
                 status:  opts[:status] || 200,
                 headers: { "Content-Type" => "application/json" })
  end

  def make_error_stub(status, body = "error message")
    stub_request(:post, impersonation_url)
      .with(headers: { "Authorization" => "Bearer source_token" })
      .to_return(
        body: body,
        status: status,
        headers: { "Content-Type" => "application/json" }
      )
  end

  before :example do
    @base_creds = double("Credentials")
    @source_creds = double("Credentials")
    allow(@base_creds).to receive(:duplicate).and_return(@source_creds)
    allow(@source_creds).to receive(:updater_proc).and_return(
      proc { |hash, opts = {}| hash.clone.tap { |h| h[:authorization] = "Bearer source_token" } }
    )
  end

  describe "#initialize" do
    it "raises ArgumentError when both base_credentials and source_credentials are missing" do
      expect {
        Google::Auth::ImpersonatedServiceAccountCredentials.make_creds({
          impersonation_url: impersonation_url,
          scope: ["scope1", "scope2"]
        })
      }.to raise_error(ArgumentError, "Missing required option: either :base_credentials or :source_credentials")
    end

    it "raises ArgumentError when impersonation_url is missing" do
      expect {
        Google::Auth::ImpersonatedServiceAccountCredentials.make_creds({
          base_credentials: @base_creds,
          scope: ["scope1", "scope2"]
        })
      }.to raise_error(ArgumentError, "Missing required option: :impersonation_url")
    end

    it "raises ArgumentError when scope is missing" do
      expect {
        Google::Auth::ImpersonatedServiceAccountCredentials.make_creds({
          base_credentials: @base_creds,
          impersonation_url: impersonation_url
        })
      }.to raise_error(ArgumentError, "Missing required option: :scope")
    end

    it "does not raise error when source_credentials is provided without base_credentials" do
      expect {
        Google::Auth::ImpersonatedServiceAccountCredentials.make_creds({
          source_credentials: @source_creds,
          impersonation_url: impersonation_url,
          scope: ["scope1", "scope2"]
        })
      }.not_to raise_error
    end

    it "should call duplicate when available" do

      creds = Google::Auth::ImpersonatedServiceAccountCredentials.make_creds({
        base_credentials: @base_creds,
        impersonation_url: impersonation_url,
        scope: ["scope1", "scope2"]
      })
      expect(@base_creds).to have_received(:duplicate)
      expect(creds.base_credentials).to eq(@base_creds)
      expect(creds.source_credentials).to eq(@source_creds)
    end

    it "should use base creds if they don't duplicate" do
      creds = Google::Auth::ImpersonatedServiceAccountCredentials.make_creds({
        base_credentials: @base_creds,
        impersonation_url: impersonation_url,
        scope: ["scope1", "scope2"]
      })
      expect(creds.base_credentials).to eq(@base_creds)
    end
  end

  describe ".make_creds option validation (non-JSON)" do
    it "does not warn for recognized non-JSON options including nil json_key_io" do
      expect do
        Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
          json_key_io: nil,
          base_credentials: @base_creds,
          impersonation_url: impersonation_url,
          scope: ["scope1"]
        )
        Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
          source_credentials: @source_creds,
          impersonation_url: impersonation_url,
          scope: ["scope1"]
        )
      end.not_to output.to_stderr
    end

    it "warns for unrecognized non-JSON options" do
      connection = Faraday.new
      [
        [:universe_domain, "example.com", /:universe_domain/],
        [:universe_domain, nil, /:universe_domain/],
        [:default_connection, connection, /:default_connection/],
        ["scope", ["scope1"], /"scope"/]
      ].each do |key, value, pattern|
        expect do
          Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
            :base_credentials => @base_creds,
            :impersonation_url => impersonation_url,
            :scope => ["scope1"],
            key => value
          )
        end.to output(
          /Ignoring unrecognized option\(s\) for ImpersonatedServiceAccountCredentials: #{pattern.source}/
        ).to_stderr
      end
    end

    it "keeps option allowlist constants private" do
      expect(described_class.constants(false)).not_to include(
        :VALID_MAKE_CREDS_OPTIONS,
        :VALID_JSON_MAKE_CREDS_OPTIONS
      )
    end

    it "loads and validates options when required standalone" do
      lib_dir = File.expand_path "../../lib", __dir__
      script = <<~RUBY
        Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
          impersonation_url: "https://iamcredentials.example.com/v1/projects/-/serviceAccounts/test:generateAccessToken",
          source_credentials: Object.new,
          scope: ["scope1"],
          universe_domain: "example.com"
        )
      RUBY
      _stdout, stderr, status = Open3.capture3(
        RbConfig.ruby,
        "-I#{lib_dir}",
        "-rgoogleauth/impersonated_service_account",
        "-e",
        script
      )
      expect(status.success?).to be(true), "Standalone require failed: #{stderr}"
      expect(stderr).to include(
        "Ignoring unrecognized option(s) for ImpersonatedServiceAccountCredentials: :universe_domain"
      )
    end
  end

  describe "#apply" do
    before :each do
      @stub = make_auth_stubs(access_token: "1/abcde", expireTime: (Time.now.utc + 3600).to_s)
    end

    it "should call apply! of the base credentials" do
      creds = Google::Auth::ImpersonatedServiceAccountCredentials.make_creds({
        base_credentials: @base_creds,
        impersonation_url: impersonation_url,
        scope: ["scope1", "scope2"]
      })

      creds.apply!({})

      expect(@source_creds).to have_received(:updater_proc)
    end

    it "should post to impersonation url" do
      creds = Google::Auth::ImpersonatedServiceAccountCredentials.make_creds({
        base_credentials: @base_creds,
        impersonation_url: impersonation_url,
        scope: ["scope1", "scope2"]
      })

      headers = {}
      creds.apply!(headers)
      
      expect(@stub).to have_been_requested.once
      expect(headers[Google::Auth::ImpersonatedServiceAccountCredentials::AUTH_METADATA_KEY]).to eq("Bearer 1/abcde")
    end

    it "should update internal state" do
      creds = Google::Auth::ImpersonatedServiceAccountCredentials.make_creds({
        base_credentials: @base_creds,
        impersonation_url: impersonation_url,
        scope: ["scope1", "scope2"]
      })

      creds.apply!({})
      
      expect(creds.access_token).to eq("1/abcde")
      expect(creds.expires_within? 3600).to be true
    end

    it "should correctly apply auth headers when source is a real UserRefreshCredentials" do
      source_creds = Google::Auth::UserRefreshCredentials.new(
        client_id: "client_id",
        client_secret: "client_secret",
        refresh_token: "refresh_token"
      )
      source_creds.access_token = "source_user_token"

      creds = Google::Auth::ImpersonatedServiceAccountCredentials.new(
        source_credentials: source_creds,
        impersonation_url: impersonation_url,
        scope: ["scope1"]
      )

      token_stub = stub_request(:post, impersonation_url)
        .with(headers: { "Authorization" => "Bearer source_user_token" })
        .to_return(
          body: JSON.generate({ "accessToken" => "impersonated_token", "expireTime" => (Time.now.utc + 3600).to_s }),
          status: 200,
          headers: { "Content-Type" => "application/json" }
        )

      headers = {}
      creds.apply!(headers)

      expect(token_stub).to have_been_requested.once
      expect(headers[:authorization]).to eq("Bearer impersonated_token")
    end

    describe "duplicates" do
      before :example do
        @initial_creds = Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
          base_credentials: @base_creds,
          impersonation_url: "test-impersonation-url",
          scope: ["https://www.googleapis.com/auth/cloud-platform"]
        )
        @dup_creds = @initial_creds.duplicate
      end
  
      it "should duplicate the scope" do
        expect(@dup_creds.scope).to eq ["https://www.googleapis.com/auth/cloud-platform"]
        expect(@dup_creds.duplicate(scope: ["https://www.googleapis.com/auth/devstorage.read_only"]).scope).to eq ["https://www.googleapis.com/auth/devstorage.read_only"]
      end
  
      it "should duplicate the base_credentials" do
        expect(@dup_creds.base_credentials).to eq @base_creds
        expect(@dup_creds.duplicate(base_credentials: :bar).base_credentials).to eq :bar
      end
  
      it "should duplicate the source credentials" do
        expect(@dup_creds.source_credentials).to eq @source_creds
        expect(@dup_creds.duplicate(source_credentials: :bar).source_credentials).to eq :bar
      end
  
      it "should duplicate the impersonation_url" do
        expect(@dup_creds.impersonation_url).to eq "test-impersonation-url"
        expect(@dup_creds.duplicate(impersonation_url: "test-impersonation-url-2").impersonation_url).to eq "test-impersonation-url-2"
      end
    end
  end

  describe "error handling" do
    describe "normalize_timestamp" do
      it "raises CredentialsError with detailed information for invalid time value" do
        creds = Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
          base_credentials: @base_creds,
          impersonation_url: impersonation_url,
          scope: ["https://www.googleapis.com/auth/cloud-platform"]
        )
        
        # Allow the principal method to be called on our mock source_creds
        allow(@source_creds).to receive(:principal).and_return("test-principal")
        
        expect { creds.send(:normalize_timestamp, 12345) }.to raise_error do |error|
          expect(error).to be_a(Google::Auth::CredentialsError)
          expect(error.message).to match(/Invalid time value 12345/)
          expect(error.credential_type_name).to eq("Google::Auth::ImpersonatedServiceAccountCredentials")
          expect(error.principal).to eq("test-principal")
        end
      end
    end
    let(:creds) do
      Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
        base_credentials: @base_creds,
        impersonation_url: impersonation_url,
        scope: ["https://www.googleapis.com/auth/cloud-platform"]
      )
    end

    # Allow the principal method to be called on our mock source_creds
    before do
      allow(@source_creds).to receive(:principal).and_return("test-principal")
    end

    context "when response status is 403" do
      it "raises UnexpectedStatusError with detailed information" do
        stub = make_error_stub(403, "Permission denied")
        
        expect { creds.apply!({}) }.to raise_error do |error|
          expect(error).to be_a(Google::Auth::UnexpectedStatusError)
          expect(error.message).to match(/Unexpected error code 403.\n Permission denied/)
          expect(error.credential_type_name).to eq("Google::Auth::ImpersonatedServiceAccountCredentials")
          expect(error.principal).to eq("test-principal")
        end
        
        expect(stub).to have_been_requested.once
      end
    end

    context "when response status is 500" do
      it "raises UnexpectedStatusError with detailed information" do
        stub = make_error_stub(500, "Internal server error")
        
        expect { creds.apply!({}) }.to raise_error do |error|
          expect(error).to be_a(Google::Auth::UnexpectedStatusError)
          expect(error.message).to match(/Unexpected error code 500.\n Internal server error/)
          expect(error.credential_type_name).to eq("Google::Auth::ImpersonatedServiceAccountCredentials")
          expect(error.principal).to eq("test-principal")
        end
        
        expect(stub).to have_been_requested.once
      end
    end

    context "when response status is other error code (e.g. 401)" do
      it "raises AuthorizationError with detailed information" do
        stub = make_error_stub(401, "Unauthorized")
        
        expect { creds.apply!({}) }.to raise_error do |error|
          expect(error).to be_a(Google::Auth::AuthorizationError)
          expect(error.message).to match(/Unexpected error code 401.\n Unauthorized/)
          expect(error.credential_type_name).to eq("Google::Auth::ImpersonatedServiceAccountCredentials")
          expect(error.principal).to eq("test-principal")
        end
        
        expect(stub).to have_been_requested.once
      end
    end
  end

  describe "connection options" do
    let(:impersonation_url) { "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/test:generateAccessToken" }
    let(:connection) { Faraday.new }

    let(:impersonated_json) do
      {
        type: "impersonated_service_account",
        service_account_impersonation_url: impersonation_url,
        scopes: ["https://www.googleapis.com/auth/cloud-platform"],
        source_credentials: {
          type: "authorized_user",
          client_id: "client_id",
          client_secret: "client_secret",
          refresh_token: "refresh_token"
        }
      }
    end

    def make_creds options = {}
      Google::Auth::ImpersonatedServiceAccountCredentials.make_creds(
        options.merge(json_key_io: StringIO.new(JSON.generate(impersonated_json)))
      )
    end

    it "uses a dedicated connection for impersonation without changing the source" do
      creds = make_creds
      creds.source_credentials.access_token = "source-token"
      allow(Faraday).to receive(:default_connection).and_return(Faraday.new { |f| f.adapter :test })
      request = stub_request(:post, impersonation_url)
        .with(headers: { "Authorization" => "Bearer source-token" })
        .to_return(body: JSON.generate(accessToken: "impersonated-token", expireTime: (Time.now + 3600).utc.iso8601))

      creds.apply!({})

      expect(request).to have_been_requested.once
      expect(creds.access_token).to eq("impersonated-token")
      expect(creds.source_credentials.build_default_connection).to be_nil
    end

    it "uses :default_connection for the impersonation and source credentials" do
      creds = make_creds default_connection: connection

      expect(creds.send(:connection)).to be(connection)
      expect(creds.source_credentials.build_default_connection).to be(connection)
    end

    it "uses :connection_builder for the impersonation and source credentials" do
      creds = make_creds connection_builder: -> { connection }

      expect(creds.send(:connection)).to be(connection)
      expect(creds.source_credentials.build_default_connection).to be(connection)
    end

    it "sends the source token and impersonation requests through the connection" do
      stubs = Faraday::Adapter::Test::Stubs.new
      stubs.post("https://oauth2.googleapis.com/token") do
        [200, { "Content-Type" => "application/json" },
         JSON.generate(access_token: "source-token", token_type: "Bearer", expires_in: 3600)]
      end
      stubs.post(impersonation_url) do
        [200, { "Content-Type" => "application/json" },
         JSON.generate(accessToken: "impersonated-token", expireTime: (Time.now + 3600).utc.iso8601)]
      end
      test_connection = Faraday.new { |f| f.adapter :test, stubs }
      creds = make_creds default_connection: test_connection

      creds.send :fetch_access_token!

      expect(creds.access_token).to eq("impersonated-token")
      stubs.verify_stubbed_calls
    end

    it "calls :connection_builder for each request" do
      stubs = Faraday::Adapter::Test::Stubs.new
      stubs.post("https://oauth2.googleapis.com/token") do
        [200, { "Content-Type" => "application/json" },
         JSON.generate(access_token: "source-token", token_type: "Bearer", expires_in: 3600)]
      end
      stubs.post(impersonation_url) do
        [200, { "Content-Type" => "application/json" },
         JSON.generate(accessToken: "impersonated-token", expireTime: (Time.now + 3600).utc.iso8601)]
      end
      builds = 0
      builder = lambda do
        builds += 1
        Faraday.new { |f| f.adapter :test, stubs }
      end
      creds = make_creds connection_builder: builder

      creds.send :fetch_access_token!
      creds.send :fetch_access_token!

      # One source token request, whose token is reused, and two
      # impersonation requests
      expect(builds).to eq(3)
      stubs.verify_stubbed_calls
    end

    it "does not change source credentials passed to new" do
      source = Google::Auth::UserRefreshCredentials.new(
        client_id: "client_id", client_secret: "client_secret", refresh_token: "refresh_token"
      )
      creds = Google::Auth::ImpersonatedServiceAccountCredentials.new(
        source_credentials: source,
        impersonation_url: impersonation_url,
        scope: ["https://www.googleapis.com/auth/cloud-platform"]
      )

      creds.configure_connection default_connection: connection

      expect(creds.send(:connection)).to be(connection)
      expect(source.build_default_connection).to be_nil
    end

    it "applies connection options passed to duplicate" do
      creds = make_creds.duplicate default_connection: connection

      expect(creds.send(:connection)).to be(connection)
    end

    it "receives the connection through application default credentials" do
      key_file = Tempfile.new ["impersonated", ".json"]
      key_file.write JSON.generate(impersonated_json)
      key_file.close
      ENV["GOOGLE_APPLICATION_CREDENTIALS"] = key_file.path

      creds = Google::Auth.get_application_default(
        "https://www.googleapis.com/auth/cloud-platform",
        default_connection: connection
      )

      expect(creds).to be_a(Google::Auth::ImpersonatedServiceAccountCredentials)
      expect(creds.send(:connection)).to be(connection)
    ensure
      ENV.delete "GOOGLE_APPLICATION_CREDENTIALS"
      key_file&.unlink
    end
  end
end
