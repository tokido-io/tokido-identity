package io.tokido.identity.spring;

import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.domain.JavaCodeUnit;
import com.tngtech.archunit.core.domain.JavaModifier;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import org.apiguardian.api.API;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/** Every public type says whether it is supported, and supported types do not expose internal ones. All modules. */
class PublicApiTest {

    private final JavaClasses classes = new ClassFileImporter()
            .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
            .importPackages("io.tokido.identity");

    @Test
    void every_module_is_checked() {
        assertThat(classes.stream().map(JavaClass::getPackageName)).contains("io.tokido.identity.client",
                "io.tokido.identity.engine", "io.tokido.identity.http", "io.tokido.identity.dev",
                "io.tokido.identity.test", "io.tokido.identity.jdbc", "io.tokido.identity.federation",
                "io.tokido.identity.spring");
    }

    @Test
    void every_public_type_is_marked() {
        assertThat(publicTypes().filter(type -> status(type) == null).map(JavaClass::getName)).isEmpty();
    }

    @Test
    void supported_types_do_not_expose_internal_ones() {
        assertThat(publicTypes().filter(type -> status(type) != API.Status.INTERNAL).flatMap(type ->
                exposed(type).filter(other -> status(other) == API.Status.INTERNAL)
                        .map(other -> type.getName() + " exposes " + other.getName()))).isEmpty();
    }

    private Stream<JavaClass> publicTypes() {
        return classes.stream().filter(PublicApiTest::isPublic);
    }

    private static boolean isPublic(JavaClass type) {
        return !type.isAnonymousClass() && !type.isLocalClass() && type.getModifiers().contains(JavaModifier.PUBLIC)
                && type.getEnclosingClass().map(PublicApiTest::isPublic).orElse(true);
    }

    private static API.Status status(JavaClass type) {
        return type.tryGetAnnotationOfType(API.class).map(API::status)
                .orElseGet(() -> type.getEnclosingClass().map(PublicApiTest::status).orElse(null));
    }

    private static Stream<JavaClass> exposed(JavaClass type) {
        Stream<JavaClass> members = type.getCodeUnits().stream()
                .filter(unit -> unit.getModifiers().contains(JavaModifier.PUBLIC)
                        || unit.getModifiers().contains(JavaModifier.PROTECTED))
                .filter(unit -> !unit.isAnnotatedWith(API.class)
                        || unit.getAnnotationOfType(API.class).status() != API.Status.INTERNAL)
                .flatMap(PublicApiTest::signature);
        Stream<JavaClass> fields = type.getFields().stream()
                .filter(field -> field.getModifiers().contains(JavaModifier.PUBLIC))
                .flatMap(field -> field.getAllInvolvedRawTypes().stream());
        Stream<JavaClass> parents = Stream.concat(type.getAllRawInterfaces().stream(),
                type.getRawSuperclass().stream());
        return Stream.of(members, fields, parents).flatMap(s -> s).distinct();
    }

    private static Stream<JavaClass> signature(JavaCodeUnit unit) {
        return Stream.concat(unit.getReturnType().getAllInvolvedRawTypes().stream(),
                unit.getParameterTypes().stream().map(p -> List.copyOf(p.getAllInvolvedRawTypes())).flatMap(List::stream));
    }
}
