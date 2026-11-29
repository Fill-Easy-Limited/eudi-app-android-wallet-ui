/*
 * Copyright (c) 2026 European Commission
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be approved by the European
 * Commission - subsequent versions of the EUPL (the "Licence"); You may not use this work
 * except in compliance with the Licence.
 *
 * You may obtain a copy of the Licence at:
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software distributed under
 * the Licence is distributed on an "AS IS" basis, WITHOUT WARRANTIES OR CONDITIONS OF
 * ANY KIND, either express or implied. See the Licence for the specific language
 * governing permissions and limitations under the Licence.
 */

package eu.europa.ec.corelogic.config

import eu.europa.ec.corelogic.BuildConfig
import eu.europa.ec.corelogic.extension.getX509CertificateFromRaw
import eu.europa.ec.corelogic.extension.setEnforcement
import eu.europa.ec.corelogic.model.DocumentIdentifier
import eu.europa.ec.corelogic.provider.RegistrationCheckProvider
import eu.europa.ec.eudi.etsi119602.datamodel.Uri
import eu.europa.ec.eudi.etsi1196x2.consultation.AttestationClassifications
import eu.europa.ec.eudi.etsi1196x2.consultation.AttestationIdentifier
import eu.europa.ec.eudi.etsi1196x2.consultation.AttestationIdentifierPredicate
import eu.europa.ec.eudi.etsi1196x2.consultation.ComposeChainTrust
import eu.europa.ec.eudi.etsi1196x2.consultation.GetTrustAnchors
import eu.europa.ec.eudi.etsi1196x2.consultation.NonEmptyList
import eu.europa.ec.eudi.etsi1196x2.consultation.SupportedLists
import eu.europa.ec.eudi.etsi1196x2.consultation.ValidateCertificateChainUsingPKIXJvm
import eu.europa.ec.eudi.etsi1196x2.consultation.VerificationContext
import eu.europa.ec.eudi.etsi1196x2.consultation.validator
import eu.europa.ec.eudi.iso18013.transfer.readerauth.RevocationPolicy
import eu.europa.ec.eudi.openid4vci.CredentialReusePolicies
import eu.europa.ec.eudi.openid4vci.EudiReusePolicyType
import eu.europa.ec.eudi.wallet.EudiWalletConfig
import eu.europa.ec.eudi.wallet.dcapi.DCAPIProtocol
import eu.europa.ec.eudi.wallet.document.CreateDocumentSettings.CredentialPolicy
import eu.europa.ec.eudi.wallet.document.KeyProtectionPolicy
import eu.europa.ec.eudi.wallet.issue.openid4vci.OpenId4VciManager
import eu.europa.ec.eudi.wallet.issue.openid4vci.dpop.DPopConfig
import eu.europa.ec.eudi.wallet.logging.Logger
import eu.europa.ec.eudi.wallet.registration.OverProvidedAttestation
import eu.europa.ec.eudi.wallet.registration.RegistrationCertificateResult
import eu.europa.ec.eudi.wallet.registration.RegistrationFailureReason
import eu.europa.ec.eudi.wallet.registration.issuer.IssuerRegistrationEvaluator
import eu.europa.ec.eudi.wallet.registration.issuer.IssuerRegistrationPolicy
import eu.europa.ec.eudi.wallet.registration.relyingparty.WrpRegistrationPolicy
import eu.europa.ec.eudi.wallet.transfer.openId4vp.ClientIdScheme
import eu.europa.ec.eudi.wallet.transfer.openId4vp.Format
import eu.europa.ec.eudi.wallet.transfer.openId4vp.TransactionDataType
import eu.europa.ec.eudi.wallet.trust.PkixRevocationPolicy
import eu.europa.ec.eudi.wallet.trust.TrustPolicy
import eu.europa.ec.resourceslogic.R
import eu.europa.ec.resourceslogic.provider.ResourceProvider
import kotlinx.coroutines.runBlocking
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

internal class WalletCoreConfigImpl(
    private val registrationCheckProvider: RegistrationCheckProvider,
    private val resourceProvider: ResourceProvider,
) : WalletCoreConfig {

    private var _config: EudiWalletConfig? = null

    override val isRegistrationCheckEnabled: Boolean by lazy {
        runBlocking { registrationCheckProvider.isEnabled() }
    }

    override val readerAuthenticationEnforcement: ReaderAuthenticationEnforcement
        get() = ReaderAuthenticationEnforcement.ENFORCE_IF_PRESENT

    override val config: EudiWalletConfig
        get() {
            if (_config == null) {
                _config = EudiWalletConfig {
                    configureLogging(
                        level = if (BuildConfig.DEBUG) Logger.LEVEL_DEBUG else Logger.LEVEL_INFO
                    )
                    configureDocumentKeyCreation(
                        userAuthentication = KeyProtectionPolicy.Disabled,
                        strongBox = KeyProtectionPolicy.IfSupported,
                        userAuthenticationTimeout = 30.seconds
                    )
                    configureOpenId4Vp {
                        withClientIdSchemes(
                            listOf(
                                ClientIdScheme.X509SanDns,
                                ClientIdScheme.X509Hash
                            )
                        )
                        withSchemes(
                            listOf(
                                BuildConfig.OPENID4VP_SCHEME,
                                BuildConfig.EUDI_OPENID4VP_SCHEME,
                                BuildConfig.MDOC_OPENID4VP_SCHEME,
                                BuildConfig.HAIP_OPENID4VP_SCHEME
                            )
                        )
                        withFormats(
                            Format.MsoMdoc.ES256, Format.SdJwtVc.ES256
                        )
                        withTransactionDataTypes(
                            TransactionDataType.QES_APPROVAL,
                            TransactionDataType.QES
                        )
                    }

                    configureDCAPI {
                        withEnabled(true)
                        withSupportedProtocols(
                            DCAPIProtocol.ISO_MDOC,
                            DCAPIProtocol.OPENID4VP_V1_SIGNED,
                        )
                    }

                    val stagingAccessRoot = resourceProvider.getX509CertificateFromRaw(R.raw.staging_access_root)
                    val stagingRegistrarRoot = resourceProvider.getX509CertificateFromRaw(R.raw.staging_registrar_root)
                    val stagingSealRoot = resourceProvider.getX509CertificateFromRaw(R.raw.staging_seal_root)
                    val pkixNoRevocation = ValidateCertificateChainUsingPKIXJvm(
                        customization = { isRevocationEnabled = false }
                    )
                    val stagingSealValidator = GetTrustAnchors<VerificationContext, TrustAnchor> { _ ->
                        NonEmptyList(listOf(TrustAnchor(stagingSealRoot, null)))
                    }.validator(
                        supportedQueries = setOf<VerificationContext>(
                            VerificationContext.QEAA,
                            VerificationContext.QEAAStatus,
                            VerificationContext.PubEAA,
                            VerificationContext.PubEAAStatus,
                        ),
                        validateCertificateChain = pkixNoRevocation,
                    )
                    val stagingAccessValidator = GetTrustAnchors<VerificationContext, TrustAnchor> { _ ->
                        NonEmptyList(listOf(TrustAnchor(stagingAccessRoot, null)))
                    }.validator(
                        supportedQueries = setOf<VerificationContext>(
                            VerificationContext.WalletRelyingPartyAccessCertificate,
                        ),
                        validateCertificateChain = pkixNoRevocation,
                    )
                    val stagingTrustSource = ComposeChainTrust.of(stagingSealValidator, stagingAccessValidator)
                    val stagingClassifications = AttestationClassifications(
                        pids = AttestationIdentifierPredicate.any(
                            identifiers = setOf(
                                AttestationIdentifier.MDoc(
                                    docType = DocumentIdentifier.MdocPid.formatType
                                ),
                                AttestationIdentifier.SDJwtVc(
                                    vct = DocumentIdentifier.SdJwtPid.formatType
                                ),
                            )
                        ),
                        qEAAs = AttestationIdentifierPredicate.any(
                            identifiers = setOf(
                                AttestationIdentifier.SDJwtVc(
                                    vct = "urn:filleasy:qeaa:age:1"
                                ),
                            )
                        ),
                    )

                    configureEtsiTrust {
                        loteLocations(
                            SupportedLists(
                                pidProviders = Uri("https://trustedlist.serviceproviders.eudiw.dev/LOTE/json/PIDProviders.jwt"),
                                wrpacProviders = Uri("https://trustedlist.serviceproviders.eudiw.dev/LOTE/json/WRPACProviders.jwt"),
                                wrprcProviders = Uri("https://trustedlist.serviceproviders.eudiw.dev/LOTE/json/WRPRCProviders.jwt"),
                                pubEaaProviders = Uri("https://trustedlist.serviceproviders.eudiw.dev/LOTE/json/PubEAAProviders.jwt"),
                            )
                        )

                        classifications(stagingClassifications)

                        loteSignerTrustAnchors(
                            resourceProvider.getX509CertificateFromRaw(R.raw.pidissuerca02_eu)
                        )

                        relaxCertificateProfiles()
                        pkixRevocationPolicy(PkixRevocationPolicy.Disabled)
                    }

                    configureIssuerTrust {
                        trustSource(stagingTrustSource)
                        classifications(stagingClassifications)
                        policy {
                            default(TrustPolicy.Action.ENFORCE)
                        }
                        requireSignedMetadata()
                        configureIssuerRegistrationPolicy(
                            if (isRegistrationCheckEnabled) {
                                IssuerRegistrationPolicy.Enabled
                            } else {
                                IssuerRegistrationPolicy.Disabled
                            }
                        )
                    }

                    // Stand-in staging Registrar trust (signature & x5c chain verified by wallet-core
                    // against stagingRegistrarRoot before the evaluator runs; evaluator enforces
                    // access-cert orgId binding, expiry, status reference, QEAA_Provider entitlement,
                    // and registered VCT scope while treating the stand-in .invalid status URI as valid).
                    configureIssuerRegistrationTrust(
                        trustedCertificates = listOf(stagingRegistrarRoot),
                        revocationPolicy = RevocationPolicy.NoCheck,
                    )
                    configureIssuerRegistrationEvaluator(
                        IssuerRegistrationEvaluator { registration, accessCert, offered ->
                            val subjectDn = accessCert?.subjectX500Principal?.getName(
                                javax.security.auth.x500.X500Principal.RFC2253,
                                mapOf("2.5.4.97" to "organizationIdentifier"),
                            ).orEmpty()
                            val bound = registration.identifiers.any { id ->
                                id.value.isNotBlank() && subjectDn.contains(id.value)
                            }
                            if (!bound) {
                                return@IssuerRegistrationEvaluator RegistrationCertificateResult.Failed(
                                    RegistrationFailureReason.NOT_BOUND_TO_REQUESTER,
                                    registration,
                                )
                            }
                            val exp = registration.expiresAt
                            if (exp != null && exp < Clock.System.now()) {
                                return@IssuerRegistrationEvaluator RegistrationCertificateResult.Failed(
                                    RegistrationFailureReason.EXPIRED,
                                    registration,
                                )
                            }
                            if (registration.status == null) {
                                return@IssuerRegistrationEvaluator RegistrationCertificateResult.Failed(
                                    RegistrationFailureReason.STATUS_MISSING,
                                    registration,
                                )
                            }
                            val entitled = registration.entitlements.any {
                                it == "https://uri.etsi.org/19475/Entitlement/QEAA_Provider" ||
                                    it == "https://uri.etsi.org/19475/Entitlement/PUB_EAA_Provider" ||
                                    it == "https://uri.etsi.org/19475/Entitlement/Non_Q_EAA_Provider"
                            }
                            if (!entitled) {
                                return@IssuerRegistrationEvaluator RegistrationCertificateResult.Failed(
                                    RegistrationFailureReason.ENTITLEMENT_MISSING,
                                    registration,
                                )
                            }
                            val overProvided = offered.filter { off ->
                                val vcts = off.meta?.vctValues.orEmpty()
                                registration.providedAttestations.none { prov ->
                                    prov.format == off.format &&
                                        (vcts.isEmpty() || vcts.all { v -> prov.meta?.vctValues.orEmpty().contains(v) })
                                }
                            }.map { OverProvidedAttestation(format = it.format, meta = it.meta) }
                            RegistrationCertificateResult.Verified(
                                registration = registration,
                                overProvidedAttestations = overProvided,
                            )
                        }
                    )

                    configureDocumentStatusResolver {
                        configureTrust {
                            trustSource(stagingTrustSource)
                            classifications(stagingClassifications)
                            policy {
                                default(TrustPolicy.Action.ENFORCE)
                            }
                        }
                    }

                    configureReaderAuthentication {
                        setEnforcement(readerAuthenticationEnforcement)
                    }

                    configureWrpRegistrationPolicy(
                        if (isRegistrationCheckEnabled) {
                            WrpRegistrationPolicy.Enabled
                        } else {
                            WrpRegistrationPolicy.Disabled
                        }
                    )
                }
            }
            return _config!!
        }

    override val issuersConfig: List<VciConfig>
        get() = listOf(
            VciConfig(
                issuerUrl = "https://issuer-staging.fill-easy.com",
                config = OpenId4VciManager.Config.Builder()
                    .withClientAuthenticationType(
                        OpenId4VciManager.ClientAuthenticationType.AttestationBased(
                            clientId = "eudiw-abca"
                        )
                    )
                    .withAuthFlowRedirectionURI(BuildConfig.ISSUE_AUTHORIZATION_DEEPLINK)
                    .withParUsage(OpenId4VciManager.Config.ParUsage.IF_SUPPORTED)
                    .withDPopConfig(DPopConfig.Default)
                    .build(),
                order = 0
            ),
            VciConfig(
                issuerUrl = "https://ec.dev.issuer.eudiw.dev",
                config = OpenId4VciManager.Config.Builder()
                    .withClientAuthenticationType(
                        OpenId4VciManager.ClientAuthenticationType.AttestationBased(
                            clientId = "eudiw-abca"
                        )
                    )
                    .withAuthFlowRedirectionURI(BuildConfig.ISSUE_AUTHORIZATION_DEEPLINK)
                    .withParUsage(OpenId4VciManager.Config.ParUsage.IF_SUPPORTED)
                    .withDPopConfig(DPopConfig.Default)
                    .withSupportedCredentialReusePolicies(
                        CredentialReusePolicies.Supported(
                            policyTypes = setOf(
                                EudiReusePolicyType.RotatingBatch,
                                EudiReusePolicyType.OnceOnly,
                                EudiReusePolicyType.LimitedTime,
                            )
                        )
                    )
                    .build(),
                order = 1
            ),
            VciConfig(
                issuerUrl = "https://dev.issuer-backend.eudiw.dev",
                logoOrigins = listOf("https://eudiw.dev"),
                config = OpenId4VciManager.Config.Builder()
                    .withClientAuthenticationType(
                        OpenId4VciManager.ClientAuthenticationType.AttestationBased(
                            clientId = "eudiw-abca"
                        )
                    )
                    .withAuthFlowRedirectionURI(BuildConfig.ISSUE_AUTHORIZATION_DEEPLINK)
                    .withParUsage(OpenId4VciManager.Config.ParUsage.IF_SUPPORTED)
                    .withDPopConfig(DPopConfig.Default)
                    .withSupportedCredentialReusePolicies(
                        CredentialReusePolicies.Supported(
                            policyTypes = setOf(
                                EudiReusePolicyType.RotatingBatch,
                                EudiReusePolicyType.OnceOnly,
                                EudiReusePolicyType.LimitedTime,
                            )
                        )
                    )
                    .build(),
                order = 2
            )
        )

    override val documentIssuanceConfig: DocumentIssuanceConfig
        get() = DocumentIssuanceConfig(
            defaultPolicy = CredentialPolicy.RotatingBatch(
                numberOfCredentials = 1,
                reissueTriggerLifetimeLeft = 24.hours
            ),
            documentSpecificPolicies = mapOf(
                DocumentIdentifier.MdocPid to CredentialPolicy.OnceOnly(
                    numberOfCredentials = 60,
                    reissueTriggerUnused = 2
                ),
                DocumentIdentifier.SdJwtPid to CredentialPolicy.OnceOnly(
                    numberOfCredentials = 60,
                    reissueTriggerUnused = 2
                ),
            ),
            reissuanceRule = ReIssuanceRule(
                backgroundInterval = 15.minutes
            )
        )

    override val walletProviderHost: String
        get() = "https://dev.wallet-provider.eudiw.dev"
}