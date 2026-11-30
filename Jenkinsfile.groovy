@Library('Cumulus@1.3-stable') _
pipeline {
    agent {
        kubernetes {
            inheritFrom 'jenkins-jenkins-agent'
            yaml podBuilder.from([maven.podSpec(21, 'ubuntu'), trivy])
        }
    }
    options {
        timeout(time: 30, unit: 'MINUTES')
        disableConcurrentBuilds()
    }
    stages {
        stage("Setup") {
            steps {
                script {
                    env.POM_VERSION = maven.version()
                    if (env.BRANCH_IS_PRIMARY) {
                        properties([versions.releaseParameters()])
                        def currentVersion = maven.version()
                        if (versions.isRelease()) {
                            def version = versions.bump(currentVersion)
                            git.validateTag(version)
                            maven.validateVersion(version)
                            env.VERSION = version
                        }
                    } else {
                        properties([parameters([
                                booleanParam(name: 'DEPLOY', defaultValue: false, description: 'If true, runs mvn deploy instead of mvn verify.')
                        ])])
                    }
                }
            }
        }
        stage("Non-primary branch") {
            when {
                not { expression { env.BRANCH_IS_PRIMARY } }
            }
            stages {
                stage("Maven verify") {
                    when {
                        expression { !(params.DEPLOY ?: false) }
                    }
                    steps {
                        script {
                            maven.goal([goal: 'verify',
                                        extraArgs: "-Drevision=${env.POM_VERSION}",
                                        skipTests: false])
                        }
                    }
                }
                stage("Maven deploy") {
                    when {
                        expression { params.DEPLOY ?: false }
                    }
                    steps {
                        script {
                            maven.goal([goal: 'deploy',
                                        profile: 'domg',
                                        extraArgs: "-Drevision=${env.POM_VERSION}",
                                        skipTests: true])
                        }
                    }
                }
                stage("Trivy scan") {
                    steps {
                        script {
                            // TODO: scan the resulting geoserver.war file instead
                            withEnv(['TRIVY_TIMEOUT=20m']) {
                                trivy.scanFilesystem([targetPath: 'pom.xml', ignoreFile: '.trivyignore.yaml'])
                            }
                        }
                    }
                }
            }
        }
        stage("Primary branch") {
            when {
                expression { env.BRANCH_IS_PRIMARY }
            }
            stages {
                stage("Maven prepare") {
                    when {
                        expression { versions.isRelease() }
                    }
                    steps {
                        script {
                            maven.goal([goal     : 'release:clean release:prepare',
                                        profile: 'domg',
                                        version  : env.VERSION,
                                        extraArgs: "-Drevision=${env.VERSION}",
                                        skipTests: true
                            ])
                        }
                    }
                }
                stage("Maven deploy") {
                    steps {
                        script {
                            maven.goal([goal: 'deploy',
                                        profile: 'domg',
                                        extraArgs: "-Drevision=${maven.version()}"
                            ])
                        }
                    }
                }
                stage("Maven release") {
                    when {
                        expression { versions.isRelease() }
                    }
                    steps {
                        script {
                            maven.goal([goal     : 'release:perform',
                                        profile: 'domg',
                                        version  : env.VERSION,
                                        extraArgs: "-Drevision=${env.VERSION}",
                                        skipTests: true
                            ])
                        }
                    }
                }
            }
        }
    }
    post {
        always {
            script {
                pipelineSummary([sonarProjectKey: null])
            }
        }
    }
}
