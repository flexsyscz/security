<?php declare(strict_types=1);

/**
 * @testCase
 */

namespace Tests\Authorizator;

use Flexsyscz\Security\Authorizator\Attributes\AllowedRole;
use Flexsyscz\Security\Authorizator\Attributes\RequiredPermission;
use Flexsyscz\Security\Authorizator\Privilege;
use ReflectionMethod;
use ReflectionProperty;
use Tester\Assert;
use Tester\TestCase;
use Tests\Resources\AclPresenter;
use Tests\Resources\Role;
use Tests\Resources\RolePresenter;

require __DIR__ . '/../bootstrap.php';


final class AttributesTest extends TestCase
{
	public function testRequiredPermissionAcceptsStringsAndEnums(): void
	{
		Assert::same(['view', 'delete'], (new RequiredPermission('view', Privilege::Delete))->privileges);
		Assert::same([], (new RequiredPermission)->privileges);
	}


	public function testAllowedRoleAcceptsStringsAndEnums(): void
	{
		Assert::same(['admin', 'editor'], (new AllowedRole(Role::Admin, 'editor'))->roles);
	}


	public function testNamedArgumentsAreIgnoredAsKeys(): void
	{
		$attribute = (new ReflectionMethod(AclPresenter::class, 'createComponentGrid'))->getAttributes(RequiredPermission::class)[0];
		Assert::same(['delete'], $attribute->newInstance()->privileges);
	}


	public function testRepeatable(): void
	{
		$attributes = (new ReflectionMethod(AclPresenter::class, 'actionEdit'))->getAttributes(RequiredPermission::class);
		Assert::same([['update'], ['create']], array_map(fn($a) => $a->newInstance()->privileges, $attributes));

		$attributes = (new ReflectionMethod(RolePresenter::class, 'actionRead'))->getAttributes(AllowedRole::class);
		Assert::same([['reader'], ['editor']], array_map(fn($a) => $a->newInstance()->roles, $attributes));
	}


	public function testTargetIsClassOrMethod(): void
	{
		$object = new class {
			#[RequiredPermission('view')]
			public int $property = 0;
		};
		$attribute = (new ReflectionProperty($object, 'property'))->getAttributes(RequiredPermission::class)[0];
		Assert::exception(fn() => $attribute->newInstance(), \Error::class, '%a%cannot target property%a%');
	}
}


(new AttributesTest)->run();
